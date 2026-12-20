use crate::AppResult;
use crate::config::Config;
use crate::geosite;
use crate::input::Format;
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tokio::fs as async_fs;
use tokio::io::AsyncWriteExt;

#[derive(Debug)]
struct DownloadTask {
    category: String,
    url: String,
    format: Format,
    save_path: PathBuf,
}

#[derive(Debug)]
struct GeositeTask {
    category: String,
    selector: String,
    database_url: String,
    save_path: PathBuf,
}

pub(crate) async fn download_all_rules(config: &Config) -> AppResult<()> {
    let client = reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (compatible; RuleTool/1.0)")
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|error| format!("创建HTTP客户端失败: {}", error))?;

    let url_tasks = collect_download_tasks(config)?;
    let geosite_tasks = collect_geosite_tasks(config)?;
    let total = url_tasks.len() + geosite_tasks.len();
    println!("准备处理 {} 个规则源...", total);

    let mut success = 0usize;
    let mut failed = 0usize;

    for (category, selector, result) in process_geosite_tasks(&client, &geosite_tasks).await {
        match result {
            Ok(rule_count) => {
                success += 1;
                println!(
                    "  ✓ [{}] geosite:{} ({} 条规则)",
                    category, selector, rule_count
                );
            }
            Err(error) => {
                failed += 1;
                eprintln!("  ✗ [{}] geosite:{} {}", category, selector, error);
            }
        }
    }

    let results: Vec<_> = stream::iter(url_tasks)
        .map(|task| {
            let client = client.clone();
            async move {
                let result = download_file(&client, &task).await;
                (task.category, task.url, result)
            }
        })
        .buffer_unordered(config.concurrent_downloads())
        .collect()
        .await;

    for (category, url, result) in results {
        match result {
            Ok(()) => {
                success += 1;
                println!("  ✓ [{}] {}", category, url);
            }
            Err(error) => {
                failed += 1;
                eprintln!("  ✗ [{}] {}", category, error);
            }
        }
    }

    println!("\n下载完成: {} 成功, {} 失败", success, failed);

    if failed > 0 {
        return Err(format!(
            "{} 个规则源处理失败，已中止生成产物（{} 个成功）",
            failed, success
        ));
    }

    Ok(())
}

async fn process_geosite_tasks(
    client: &reqwest::Client,
    tasks: &[GeositeTask],
) -> Vec<(String, String, AppResult<usize>)> {
    if tasks.is_empty() {
        return Vec::new();
    }

    let database_results = download_geosite_databases(client, tasks).await;

    tasks
        .iter()
        .map(|task| {
            let result = match database_results.get(&task.database_url) {
                Some(Ok(database)) => database.write_rules_file(&task.selector, &task.save_path),
                Some(Err(error)) => Err(error.clone()),
                None => Err("geosite_db 下载结果不存在".to_string()),
            };

            (task.category.clone(), task.selector.clone(), result)
        })
        .collect()
}

async fn download_geosite_databases(
    client: &reqwest::Client,
    tasks: &[GeositeTask],
) -> BTreeMap<String, AppResult<geosite::Database>> {
    let mut unique_urls = tasks
        .iter()
        .map(|task| task.database_url.clone())
        .collect::<Vec<_>>();
    unique_urls.sort_unstable();
    unique_urls.dedup();

    let results: Vec<_> = stream::iter(unique_urls)
        .map(|url| {
            let client = client.clone();
            async move {
                let result = download_bytes(&client, &url)
                    .await
                    .map_err(|error| format!("下载 geosite_db 失败: {}", error))
                    .and_then(|bytes| geosite::Database::decode(&bytes));
                (url, result)
            }
        })
        .buffer_unordered(4)
        .collect()
        .await;

    results.into_iter().collect()
}

fn collect_download_tasks(config: &Config) -> AppResult<Vec<DownloadTask>> {
    let mut tasks = Vec::new();
    let mut planned_paths = BTreeMap::<PathBuf, String>::new();

    for (category_name, category) in &config.categories {
        let category_dir = config.temp_dir.join(category_name);
        fs::create_dir_all(&category_dir)
            .map_err(|error| format!("创建目录失败 {:?}: {}", category_dir, error))?;

        for source in &category.urls {
            let (url, format) = source.parts();
            let save_path = category_dir.join(build_filename(url));
            if let Some(existing_url) = planned_paths.insert(save_path.clone(), url.to_owned()) {
                return Err(format!(
                    "规则源文件名冲突: {} 与 {} 都会写入 {:?}",
                    existing_url, url, save_path
                ));
            }

            tasks.push(DownloadTask {
                category: category_name.clone(),
                url: url.to_owned(),
                format,
                save_path,
            });
        }
    }

    Ok(tasks)
}

fn collect_geosite_tasks(config: &Config) -> AppResult<Vec<GeositeTask>> {
    let mut tasks = Vec::new();

    for (category_name, category) in &config.categories {
        if category.geosite.is_empty() {
            continue;
        }

        let Some(database_url) = category.geosite_db.as_ref() else {
            return Err(format!("分类 {} 缺少 geosite_db 配置", category_name));
        };

        let category_dir = config.temp_dir.join(category_name);
        fs::create_dir_all(&category_dir)
            .map_err(|error| format!("创建目录失败 {:?}: {}", category_dir, error))?;

        for (index, selector) in category.geosite.iter().enumerate() {
            tasks.push(GeositeTask {
                category: category_name.clone(),
                selector: selector.clone(),
                database_url: database_url.clone(),
                save_path: category_dir.join(format!("geosite_{index}.list")),
            });
        }
    }

    Ok(tasks)
}

async fn download_file(client: &reqwest::Client, task: &DownloadTask) -> AppResult<()> {
    let bytes = download_bytes(client, &task.url).await?;
    let content = task
        .format
        .convert(&bytes)
        .map_err(|error| format!("{}: {}", task.url, error))?;
    let save_path = &task.save_path;

    let mut file = async_fs::File::create(save_path)
        .await
        .map_err(|error| format!("创建文件失败 {:?}: {}", save_path, error))?;

    file.write_all(content.as_bytes())
        .await
        .map_err(|error| format!("写入文件失败 {:?}: {}", save_path, error))?;

    Ok(())
}

async fn download_bytes(client: &reqwest::Client, url: &str) -> AppResult<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| format!("请求失败 {}: {}", url, error))?;

    if !response.status().is_success() {
        return Err(format!("下载失败 {}: HTTP {}", url, response.status()));
    }

    response
        .bytes()
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|error| format!("读取响应失败 {}: {}", url, error))
}

fn build_filename(url: &str) -> String {
    format!("{:x}", Sha256::digest(url.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{Config, collect_geosite_tasks};

    #[test]
    fn geosite_selectors_that_sanitize_alike_get_separate_files() {
        let dir = std::env::temp_dir().join(format!("seshat-geosite-paths-{}", std::process::id()));
        let config: Config = toml::from_str(&format!(
            r#"
temp_dir = '{}'

[categories.Test]
geosite = ["test@cn", "test_cn"]
geosite_db = "https://example.com/geosite.dat"
"#,
            dir.display()
        ))
        .unwrap();

        let tasks = collect_geosite_tasks(&config).unwrap();
        std::fs::remove_dir_all(dir).unwrap();

        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].selector, "test@cn");
        assert_eq!(tasks[1].selector, "test_cn");
        assert_ne!(tasks[0].save_path, tasks[1].save_path);
        assert_eq!(tasks[0].database_url, tasks[1].database_url);
    }
}
