# CPA JSON 额度批量检测

用于批量检测 CLIProxyAPI/Codex 格式的单账号 JSON 文件是否能成功获取额度信息。能成功请求额度接口的账号标记为有效；明确鉴权失败的账号标记为无效，并可自动把 `.json` 改名为 `.xjson`。

仅用于你自己拥有或已获授权的账号文件。工具不会在界面或日志里输出 token。

## 安装

```powershell
python -m pip install -r requirements.txt
```

## 图形界面

```powershell
python .\cpa_quota_checker.py
```

界面里可以配置：

- 检测目录和是否递归子目录
- 代理地址，留空表示不使用代理
- 代理地址根据前缀自动判断，例如 `http://127.0.0.1:7890`、`socks5://127.0.0.1:7890`、`socks5h://user:pass@127.0.0.1:7890`
- 输出格式：`不改变`、`CPA`、`Codex CLI auth`、`sub2api`
- 并发数，默认 `24`
- 超时时间，单位秒
- 无效账号是否改名为 `.xjson`
- 网络/代理失败是否也改名
- 刷新 access token 后是否写回 JSON

默认不会把网络或代理失败的文件改名，避免代理临时异常时误处理账号文件。如需严格按“没获取到额度就改名”，勾选“网络/代理失败也改名”。表格里的信息列只显示摘要，选中账号后可在“选中账号详情”里查看完整错误信息。

工具会按 JSON 内容自动识别 CPA、Codex CLI 原生 auth、sub2api 三种格式，不依赖文件名。选择输出格式时不会覆盖原文件，会在所选账号文件夹下生成 `converted_<格式>_<时间>` 文件夹。

## 命令行

```powershell
python .\cpa_quota_checker.py --cli --folder . --proxy socks5://127.0.0.1:7890 --workers 24
python .\cpa_quota_checker.py --cli --folder . --output-format cpa
```

常用参数：

```powershell
python .\cpa_quota_checker.py --cli --folder . --recursive
python .\cpa_quota_checker.py --cli --folder . --proxy http://127.0.0.1:7890
python .\cpa_quota_checker.py --cli --folder . --no-rename
python .\cpa_quota_checker.py --cli --folder . --rename-check-failed
python .\cpa_quota_checker.py --cli --folder . --output-format sub2api
```

每次检测会在程序同目录生成 `cpa_check_results_*.csv`。

## 打包 exe

先安装打包依赖：

```powershell
python -m pip install -r requirements.txt
python -m pip install pyinstaller
```

然后运行：

```powershell
.\build_exe.ps1
```

生成文件在 `dist\CPA-Quota-Checker.exe`。分发时只需要给这个 exe；配置文件和检测结果 CSV 会生成在 exe 所在目录。
