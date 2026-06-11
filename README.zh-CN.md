# 重复文件嗅探器

Duplicate File Sniffer 是一个零第三方依赖的 Python 工具，用于在本地大容量磁盘中查找重复文件。它会先扫描文件元数据，再按文件大小筛选候选文件，可选使用快速指纹进行预筛，最后用完整文件哈希确认重复文件。

这个工具适合 Windows 多数据盘场景，例如同时扫描 `D:\`、`E:\`、`F:\`。它支持缓存和多次运行：如果中途停止，下次运行可以复用已经计算过的快速指纹和 MD5，不需要从头完整读取所有文件。

## 功能特性

- 支持扫描一个或多个目录/盘符，例如 `D:\`、`E:\`、`F:\`。
- 先按文件大小分组，避免对明显不同的文件做哈希。
- 支持快速指纹预筛：读取文件开头、中间、结尾的部分内容。
- 默认使用 MD5 作为最终重复判断依据。
- 大文件分块读取，避免占用大量内存。
- 使用 SQLite 缓存：
  - 文件树快照；
  - 快速指纹；
  - 完整文件哈希。
- 支持重复运行：路径、大小、修改时间未变化的文件会复用缓存。
- 第二步查重阶段会按配置间隔输出进度，默认每 1000 个文件输出一次。
- 可配置跳过系统目录或指定目录。
- 不会删除、移动、修改任何被扫描的文件。
- 输出 CSV 报告，可用 Excel、LibreOffice 或其他表格工具打开。

## 工作流程

脚本主要分为三个阶段：

### 1. 扫描文件树

- 遍历配置中的扫描路径。
- 记录每个文件的路径、大小、修改时间。
- 将文件树快照保存到 SQLite 缓存。

### 2. 查找重复文件

- 按文件大小分组。
- 只有大小相同的文件才会进入候选列表。
- 如果启用快速指纹，则读取文件开头、中间、结尾的小段内容做预筛。
- 只有快速指纹也相同的文件才会计算完整 MD5。
- 最终以完整 MD5 相同作为重复文件判断依据。

### 3. 输出报告

在配置的输出目录中生成 CSV 报告。

## 环境要求

- 推荐 Python 3.10 或更新版本。
- 不需要安装任何第三方 Python 包。
- 主要面向 Windows 使用场景；核心逻辑只依赖 Python 标准库，其他系统也可按路径配置使用。

## 快速开始

在项目目录运行：

```bash
python duplicate_file_sniffer.py
```

如果使用 Anaconda Python，例如：

```bash
C:/ProgramData/Anaconda3/python.exe duplicate_file_sniffer.py
```

默认配置会扫描：

```text
D:\
E:\
F:\
```

## 配置文件

编辑 `config.json` 可以修改扫描目录、排除目录、缓存位置和进度输出间隔。

示例：

```json
{
  "scan_roots": [
    "D:\\",
    "E:\\",
    "F:\\"
  ],
  "exclude_dirs": [
    "$RECYCLE.BIN",
    "System Volume Information",
    "WindowsApps"
  ],
  "min_file_size_bytes": 1,
  "hash_algorithm": "md5",
  "use_quick_fingerprint": true,
  "quick_fingerprint_bytes": 1048576,
  "read_chunk_bytes": 8388608,
  "output_dir": "reports",
  "cache_path": ".duplicate_file_sniffer_cache.sqlite3",
  "progress_interval": 1000
}
```

## 主要配置说明

| 配置项 | 说明 |
| --- | --- |
| `scan_roots` | 要扫描的目录或盘符。 |
| `exclude_dirs` | 扫描时跳过的目录名。 |
| `min_file_size_bytes` | 忽略小于该大小的文件。如果只想找大文件重复，可设为 `1048576`。 |
| `hash_algorithm` | 完整文件哈希算法，默认 `md5`。 |
| `use_quick_fingerprint` | 是否启用快速指纹预筛。 |
| `quick_fingerprint_bytes` | 快速指纹阶段从文件开头、中间、结尾各读取多少字节。 |
| `read_chunk_bytes` | 完整哈希阶段的分块读取大小。 |
| `output_dir` | 报告输出目录。 |
| `cache_path` | SQLite 缓存文件路径。 |
| `progress_interval` | 每处理多少个文件输出一次进度。 |

## 输出报告

脚本会生成三个主要报告文件：

```text
reports/duplicate_groups.csv
reports/duplicate_files.csv
reports/scan_errors.csv
```

### `duplicate_groups.csv`

重复文件组汇总。适合按可节省空间排序。

常用字段：

- `group_id`：重复组编号；
- `md5`：该组文件的 MD5；
- `file_size_bytes`：单个文件大小；
- `file_count`：该组文件数量；
- `duplicate_count`：如果保留一个文件，其余可视为重复的数量；
- `wasted_size_bytes`：理论可节省空间；
- `example_path`：该组中的一个示例路径。

### `duplicate_files.csv`

重复文件明细。可以按 `group_id` 筛选，同一个 `group_id` 下的文件内容完全相同。

常用字段：

- `group_id`
- `md5`
- `file_size_bytes`
- `path`
- `drive`
- `extension`
- `mtime`

### `scan_errors.csv`

扫描或读取失败的文件/目录记录。遇到权限问题或访问错误时，脚本会记录错误并继续执行。

## 缓存和续跑机制

SQLite 缓存会基于以下信息保存结果：

- 文件路径；
- 文件大小；
- 文件修改时间；
- 快速指纹配置；
- 哈希算法。

如果脚本中途被 `Ctrl+C` 停止，已经写入缓存的结果会保留。下次运行时，如果文件路径、大小、修改时间没有变化，脚本会直接复用缓存中的快速指纹和完整哈希。

运行后可能会看到 SQLite 辅助文件，例如：

```text
.duplicate_file_sniffer_cache.sqlite3-wal
.duplicate_file_sniffer_cache.sqlite3-shm
```

这是正常现象。

## 安全说明

本工具对被扫描文件是只读的。它只会创建或更新：

- `output_dir` 下的报告文件；
- `cache_path` 指定的 SQLite 缓存文件。

它不会自动删除重复文件。请在表格中人工确认后再自行处理文件。

## 大磁盘扫描建议

如果第一次扫描文件太多，可以先只查找大文件重复，例如只扫描 1 MB 以上文件：

```json
"min_file_size_bytes": 1048576
```

这样可以更快找到占用空间较大的重复视频、压缩包、备份文件等。

## 开源许可

发布到 GitHub 前建议补充明确的开源许可证。对于这类小工具，MIT License 是常见选择。
