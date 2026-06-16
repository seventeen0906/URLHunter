# UrlHunter

<div align="center">

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.7+-brightgreen)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-2.0.0-orange)](https://github.com/seventeen0906/URLHunter)

一个强大的网站资产探测与URL发现工具

</div>

## 功能特性

- **递归爬取** - 智能递归提取网站URL，支持自定义深度
- **并发检测** - 多线程并发验证URL可用性，速度快
- **WAF识别** - 内置30+种WAF特征库，自动识别网站防护
- **结果导出** - 支持JSON/CSV格式导出检测结果
- **中文支持** - 完美支持中文Windows终端输出

## 快速开始

### 安装依赖

```bash
pip install requests
```

### 运行工具

```bash
python UrlHunter.py
```

运行后按提示输入：
1. 目标域名
2. 递归深度（0-3，默认2）
3. 并发线程数（10-100，默认30）
4. 是否导出结果

## 使用示例

```
__    __  _______   __               __    __
/  |  /  |/       \ /  |             /  |  /  |
$$ |  $$ |$$$$$$$  |$$ |             $$ |  $$ | __    __  _______   _$$ |_     ______    ______
$$ |  $$ |$$ |__$$ |$$ |             $$ |__$$ |/  |  /  |/       \ / $$   |   /      \ /      \
$$ |  $$ |$$    $$< $$ |             $$    $$ |$$ |  $$ |$$$$$$$  |$$$$$$/   /$$$$$$  |/$$$$$$  |
$$ |  $$ |$$$$$$$  |$$ |             $$$$$$$$ |$$ |  $$ |$$ |  $$ |  $$ | __ $$    $$ |$$ |  $$/
$$ \__$$ |$$ |  $$ |$$ |_____        $$ |  $$ |$$ \__$$ |$$ |  $$ |  $$ |/  |$$$$$$$$/ $$ |
$$    $$/ $$ |  $$ |$$       |______ $$ |  $$ |$$    $$/ $$ |  $$ |  $$  $$/ $$       |$$ |
$$$$$$$/  $$/   $$/ $$$$$$$$        $$/   $$/  $$$$$$/  $$/   $$/    $$$$/   $$$$$$$/ $$/

资产探测工具 version:2.0.0

[*]By: seventeenss
[*]Github: https://github.com/seventeen0906/

[*]请输入要探测的域名: example.com
[*]请输入递归深度(0-3,默认2): 2
[*]请输入并发线程数(10-100,默认30): 50
[*]是否导出结果?(y/n,默认n): y
[*]请输入输出文件名(默认results.json): results.json
```

## 输出示例

```
状态码    长度     WAF             标题                                             URL
200      15234    Cloudflare      Example Domain                                  https://example.com
200      8432                     About Us                                         https://example.com/about
404      512                      404 Not Found                                    https://example.com/missing
```

## 支持的WAF检测

- Cloudflare
- AWS WAF
- Akamai
- F5 ASM
- Incapsula
- Azure WAF
- 阿里云WAF
- 腾讯云WAF
- 360网站卫士
- 知道创宇
- 等30+种...

## 参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| 递归深度 | 2 | 爬取深度，0-3可选 |
| 并发线程 | 30 | 同时检测的URL数量 |
| 超时时间 | 3秒 | 单个请求超时时间 |

## 导出格式

### JSON格式
```json
{
  "timestamp": "2024-01-01T12:00:00",
  "target": "https://example.com",
  "max_depth": 2,
  "stats": {...},
  "results": [...]
}
```

### CSV格式
包含URL、状态码、标题、长度、WAF信息等字段

## 注意事项

1. 请在合法授权范围内使用
2. 建议递归深度不超过3层
3. 高并发可能触发目标WAF
4. 按Ctrl+C可安全退出并保存结果

## 作者

**seventeenss**
- Github: [seventeen0906](https://github.com/seventeen0906)

## 许可证

MIT License

## Star History

如果这个项目对你有帮助，请给个Star支持一下！
