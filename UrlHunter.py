import requests
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse
import time
from collections import defaultdict
import json
import csv
from datetime import datetime
import os
import sys
import signal

# 全局运行标志
running = True

# Windows终端中文输出兼容
def safe_print(text=''):
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode('gbk', errors='replace').decode('gbk'))

def signal_handler(sig, frame):
    """处理Ctrl+C信号"""
    global running
    print('\n\033[33m[*]检测到停止信号，正在安全退出...\033[0m')
    running = False

# 注册信号处理器
signal.signal(signal.SIGINT, signal_handler)

class UrlHunter:
    def __init__(self, url=None, max_workers=30, timeout=3, max_depth=2, output_file=None):
        self.url = url
        self.max_workers = max_workers
        self.timeout = timeout
        self.max_depth = max_depth
        self.output_file = output_file
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)

        # 跳过的文件扩展名
        self.skip_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico',
                                '.css', '.js', '.woff', '.woff2', '.ttf', '.eot',
                                '.mp4', '.mp3', '.avi', '.mov', '.pdf', '.zip',
                                '.bmp', '.webp', '.tiff'}

        # 已访问URL集合（用于递归去重）
        self.visited_urls = set()
        self.url_queue = set()

        # 统计信息
        self.stats = defaultdict(int)
        self.results = []

        # 运行标志（用于Ctrl+C停止）
        self.is_running = True

        # WAF特征库（响应头+响应体特征）
        self.waf_signatures = {
            'Cloudflare': {
                'headers': ['cf-ray', 'cloudflare', 'server: cloudflare'],
                'body': ['__cf', 'challenge-platform', 'cf_chl_opt', 'cf_clearance']
            },
            'Incapsula': {
                'headers': ['incap_ses', 'visid_incap', 'x-iinfo'],
                'body': ['incapsula', '_incapsula']
            },
            'AWS WAF': {
                'headers': ['aws-waf', 'x-amz-cf-id'],
                'body': ['aws-waf']
            },
            'Akamai': {
                'headers': ['akamaighost', 'akamai'],
                'body': ['akamai']
            },
            'F5 ASM': {
                'headers': ['tsi_', 'x-wa-info'],
                'body': ['asm']
            },
            'Barracuda': {
                'headers': ['barra_counter_session'],
                'body': ['barracuda']
            },
            'Sucuri': {
                'headers': ['sucuri', 'x-sucuri-id'],
                'body': ['sucuri', 'sucuricloud']
            },
            'Wordfence': {
                'headers': [],
                'body': ['wordfence']
            },
            'ModSecurity': {
                'headers': ['mod_security'],
                'body': ['mod_security', 'modsecurity']
            },
            'Citrix': {
                'headers': ['ns_'],
                'body': ['citrix']
            },
            'Radware': {
                'headers': ['rf-protected-by'],
                'body': ['radware']
            },
            'Fastly': {
                'headers': ['fastly', 'x-served-by'],
                'body': ['fastly']
            },
            'Microsoft Azure': {
                'headers': ['x-azure-ref'],
                'body': ['azure']
            },
            'Google App Engine': {
                'headers': ['X-AppEngine'],
                'body': ['appengine']
            },
            'Aliyun': {
                'headers': ['aliyun-waf'],
                'body': ['aliyun', 'aliwaf']
            },
            'Safedog': {
                'headers': ['safedog'],
                'body': ['safedog']
            },
            'Yunjiasu': {
                'headers': ['yunjiasu'],
                'body': ['yunjiasu']
            },
            'Knownsec': {
                'headers': ['ks-waf'],
                'body': ['ks-waf']
            },
            'JIASULE': {
                'headers': ['jiasule'],
                'body': ['jiasule']
            },
            'WAF360': {
                'headers': ['360wzws'],
                'body': ['360', 'waf360']
            },
            'Chuangyu': {
                'headers': ['cy_update'],
                'body': ['cy_update']
            },
            'Baidu AI': {
                'headers': ['YDDNS'],
                'body': ['yddns']
            },
            'Tencent Cloud': {
                'headers': ['tencent', 'x-tencent'],
                'body': ['tencent']
            },
            'Trustwave': {
                'headers': ['trustwave'],
                'body': ['trustwave']
            },
            'SquidProxy': {
                'headers': ['squid', 'x-squid'],
                'body': ['squid']
            },
            'DotDefender': {
                'headers': ['x-dotdefender'],
                'body': ['dotdefender']
            },
            'NetScaler': {
                'headers': ['ns_cookie'],
                'body': ['netscaler']
            },
            'Wallarm': {
                'headers': ['wallarm', 'x-wallarm'],
                'body': ['wallarm']
            },
            'Armor': {
                'headers': ['x-armor'],
                'body': ['armor']
            },
            'StackPath': {
                'headers': ['stackpath'],
                'body': ['stackpath']
            },
            'Reblaze': {
                'headers': ['reblaze'],
                'body': ['reblaze']
            },
            'LiteSpeed': {
                'headers': ['litespeed'],
                'body': ['litespeed']
            },
            'Airee': {
                'headers': ['x-airee'],
                'body': ['airee']
            },
            'Cerber': {
                'headers': ['cerber'],
                'body': ['cerber']
            },
            'Shieldon': {
                'headers': ['shieldon'],
                'body': ['shieldon']
            },
            'DragonWAF': {
                'headers': ['dragon'],
                'body': ['dragonwaf']
            },
            'Upstream': {
                'headers': ['x-upstream'],
                'body': ['upstream']
            },
        }

        # 检测过的WAF
        self.detected_wafs = {}

    def print_menu(self):
        text = '''\033[34m
__    __  _______   __               __    __
/  |  /  |/       \\ /  |             /  |  /  |
$$ |  $$ |$$$$$$$  |$$ |             $$ |  $$ | __    __  _______   _$$ |_     ______    ______
$$ |  $$ |$$ |__$$ |$$ |             $$ |__$$ |/  |  /  |/       \\ / $$   |   /      \\ /      \\
$$ |  $$ |$$    $$< $$ |             $$    $$ |$$ |  $$ |$$$$$$$  |$$$$$$/   /$$$$$$  |/$$$$$$  |
$$ |  $$ |$$$$$$$  |$$ |             $$$$$$$$ |$$ |  $$ |$$ |  $$ |  $$ | __ $$    $$ |$$ |  $$/
$$ \\__$$ |$$ |  $$ |$$ |_____        $$ |  $$ |$$ \\__$$ |$$ |  $$ |  $$ |/  |$$$$$$$$/ $$ |
$$    $$/ $$ |  $$ |$$       |______ $$ |  $$ |$$    $$/ $$ |  $$ |  $$  $$/ $$       |$$ |
$$$$$$$/  $$/   $$/ $$$$$$$$        $$/   $$/  $$$$$$/  $$/   $$/    $$$$/   $$$$$$$/ $$/

资产探测工具 version:2.0.0
\033[0m\033[35m
[*]By: seventeenss
[*]Github: https://github.com/seventeen0906/
\033[0m'''
        print(text)

        try:
            self.url = input('\033[35m[*]请输入要探测的域名: \033[0m').strip()
        except (KeyboardInterrupt, EOFError):
            print('\n\033[32m[+]程序已退出\033[0m')
            exit(0)

        if not self.url:
            print('\033[31m[!]域名不能为空\033[0m')
            exit(1)
        if not (self.url.startswith('http') or self.url.startswith('https')):
            self.url = 'https://' + self.url

        # 询问递归深度
        try:
            depth_input = input('\033[35m[*]请输入递归深度(0-3,默认2): \033[0m').strip()
            self.max_depth = int(depth_input) if depth_input.isdigit() and 0 <= int(depth_input) <= 3 else 2
        except (KeyboardInterrupt, EOFError):
            self.max_depth = 2
            print(f'\033[33m[*]使用默认深度: {self.max_depth}\033[0m')

        # 询问并发线程数
        try:
            workers_input = input('\033[35m[*]请输入并发线程数(10-100,默认30): \033[0m').strip()
            if workers_input.isdigit() and 10 <= int(workers_input) <= 100:
                self.max_workers = int(workers_input)
            else:
                self.max_workers = 30
        except (KeyboardInterrupt, EOFError):
            self.max_workers = 30
            print(f'\033[33m[*]使用默认线程数: {self.max_workers}\033[0m')

        # 询问是否导出结果
        try:
            export_choice = input('\033[35m[*]是否导出结果?(y/n,默认n): \033[0m').strip().lower()
            if export_choice == 'y':
                self.output_file = input('\033[35m[*]请输入输出文件名(默认results.json): \033[0m').strip()
                if not self.output_file:
                    self.output_file = 'results.json'
        except (KeyboardInterrupt, EOFError):
            self.output_file = None
            print('\033[33m[*]跳过导出结果\033[0m')
        print()

    def normalize_url(self, url):
        """URL规范化：去除fragment，统一scheme"""
        if not url.startswith('http'):
            return None
        parsed = urlparse(url)
        # 重建URL，去除fragment
        normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        return normalized

    def is_same_domain(self, url1, url2):
        """判断两个URL是否属于同一域名"""
        return urlparse(url1).netloc == urlparse(url2).netloc

    def detect_waf(self, response, url):
        """检测WAF特征"""
        if url in self.detected_wafs:
            return self.detected_wafs[url]

        detected = []

        # 检查响应头
        headers_str = str(response.headers).lower()
        # 检查响应体（只检查前10KB）
        body_lower = response.text[:10240].lower() if response.text else ''

        for waf_name, signatures in self.waf_signatures.items():
            # 检查header特征
            for sig in signatures['headers']:
                if sig.lower() in headers_str:
                    detected.append(waf_name)
                    break
            else:
                # 检查body特征
                for sig in signatures['body']:
                    if sig.lower() in body_lower:
                        detected.append(waf_name)
                        break

        self.detected_wafs[url] = detected if detected else None
        return detected if detected else None

    def extract_urls_from_html(self, html, base_url):
        """从HTML中提取所有URL"""
        url_list = set()

        patterns = [
            r'<a\s+(?:[^>]*?\s+)?href=["\']([^"\']+)["\']',
            r'<iframe\s+(?:[^>]*?\s+)?src=["\']([^"\']+)["\']',
            r'<link\s+(?:[^>]*?\s+)?href=["\']([^"\']+)["\']',
            r'<script\s+(?:[^>]*?\s+)?src=["\']([^"\']+)["\']',
            r'<img\s+(?:[^>]*?\s+)?src=["\']([^"\']+)["\']',
            r'action=["\']([^"\']+)["\']',
            r'window\.location\s*=\s*["\']([^"\']+)["\']',
            r'["\'](https?://[^"\']+)["\']',
        ]

        for pattern in patterns:
            for match in re.finditer(pattern, html, re.IGNORECASE):
                url = match.group(1)

                # 处理相对路径
                if not url.startswith('http'):
                    url = urljoin(base_url, url)

                # 跳过非HTTP协议
                parsed = urlparse(url)
                if parsed.scheme not in ('http', 'https'):
                    continue

                # 跳过静态资源
                if any(url.lower().endswith(ext) for ext in self.skip_extensions):
                    continue

                # 规范化
                normalized = self.normalize_url(url)
                if normalized:
                    url_list.add(normalized)

        return url_list

    def get_html_text(self, response):
        """获取正确解码的HTML文本"""
        # 1. 从Content-Type获取charset
        content_type = response.headers.get('content-type', '')
        charset = None
        if 'charset=' in content_type.lower():
            match = re.search(r'charset=([^;]+)', content_type, re.IGNORECASE)
            if match:
                charset = match.group(1).strip()

        # 2. 如果有charset，直接用content解码
        if charset:
            try:
                return response.content.decode(charset)
            except:
                pass

        # 3. 否则用apparent_encoding
        if response.apparent_encoding:
            try:
                response.encoding = response.apparent_encoding
                return response.text
            except:
                pass

        # 4. 最后尝试UTF-8
        try:
            return response.content.decode('utf-8')
        except:
            return response.content.decode('gbk', errors='ignore')

    def find_urls_recursive(self, url, current_depth=0):
        """递归提取URL"""
        if not self.is_running:
            return set()

        if current_depth >= self.max_depth:
            return set()

        if url in self.visited_urls:
            return set()

        self.visited_urls.add(url)
        new_urls = set()

        try:
            print(f"\033[33m[*][深度{current_depth+1}] 正在提取 {urlparse(url).netloc + urlparse(url).path}...\033[0m")

            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            html_text = self.get_html_text(response)

            print(f"\033[32m[+] 响应: {response.status_code} | 长度: {len(html_text)}\033[0m")

            # 检测WAF
            waf_list = self.detect_waf(response, url)
            if waf_list:
                print(f"\033[35m[!] 检测到WAF: {', '.join(waf_list)}\033[0m")

            urls = self.extract_urls_from_html(html_text, url)
            print(f"\033[32m[+] 提取到 {len(urls)} 个新URL\033[0m")

            # 递归处理同域名URL
            if current_depth + 1 < self.max_depth:
                same_domain_urls = {u for u in urls if self.is_same_domain(u, url)}
                for next_url in same_domain_urls:
                    if not self.is_running:
                        break
                    if next_url not in self.visited_urls:
                        recursive_urls = self.find_urls_recursive(next_url, current_depth + 1)
                        new_urls.update(recursive_urls)

            new_urls.update(urls)
            self.stats['urls_extracted'] += len(urls)

        except requests.exceptions.RequestException as e:
            print(f"\033[31m[!] 请求失败: {e}\033[0m")
            self.stats['failed_requests'] += 1
        except Exception as e:
            print(f"\033[31m[!] 提取URL时出错: {e}\033[0m")

        return new_urls

    def check_single_url(self, url):
        """检查单个URL（并发执行的核心函数）"""
        if not self.is_running:
            return {'url': url, 'status': 'CANCELLED', 'title': '已取消', 'length': 0, 'success': False, 'waf': []}

        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True, stream=True)
            status_code = response.status_code

            # 使用正确编码获取HTML
            html_text = self.get_html_text(response)

            # 只读取前8KB用于提取title
            content_partial = html_text[:8192] if html_text else ''
            title_match = re.search(r'<title[^>]*>(.*?)</title>', content_partial, re.IGNORECASE | re.DOTALL)
            title = title_match.group(1).strip() if title_match else '无标题'

            # 清理title
            title = re.sub(r'<[^>]+>', '', title)
            title = re.sub(r'\s+', ' ', title).strip()
            if len(title) > 60:
                title = title[:57] + '...'

            # WAF检测
            waf_list = self.detect_waf(response, url)

            return {
                'url': url,
                'status': status_code,
                'title': title,
                'length': len(html_text) if html_text else 0,
                'success': True,
                'waf': waf_list if waf_list else []
            }

        except requests.exceptions.Timeout:
            return {'url': url, 'status': 'TIMEOUT', 'title': '超时', 'length': 0, 'success': False, 'waf': []}
        except requests.exceptions.RequestException:
            return {'url': url, 'status': 'ERROR', 'title': '请求失败', 'length': 0, 'success': False, 'waf': []}
        except Exception:
            return {'url': url, 'status': 'ERROR', 'title': '解析错误', 'length': 0, 'success': False, 'waf': []}

    def check_url_list_concurrent(self, url_list):
        """并发检查URL列表"""
        if not url_list:
            print("\033[33m[!]没有URL需要检测\033[0m")
            return

        print(f"\033[33m[*]开始并发检测 {len(url_list)} 个URL (线程数: {self.max_workers})...\033[0m")
        print(f"\033[33m[*]按 Ctrl+C 可随时停止\033[0m")
        print("\033[36m" + "=" * 110 + "\033[0m")
        print(f"\033[36m{'状态码':<8} {'长度':<8} {'WAF':<15} {'标题':<45} {'URL'}\033[0m")
        print("\033[36m" + "-" * 110 + "\033[0m")

        start_time = time.time()
        results_200 = []
        results_other = []

        try:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_url = {executor.submit(self.check_single_url, url): url for url in url_list}

                for future in as_completed(future_to_url):
                    # 检查是否被中断
                    if not self.is_running:
                        # 取消剩余的futures
                        for f in future_to_url:
                            f.cancel()
                        break

                    result = future.result()
                    self.stats['total'] += 1

                    # 保存结果用于导出
                    self.results.append(result)

                    if result['success']:
                        self.stats['success'] += 1
                        if result['status'] == 200:
                            self.stats['200'] += 1
                            results_200.append(result)
                        else:
                            results_other.append(result)
                    else:
                        self.stats['failed'] += 1
                        results_other.append(result)
        except KeyboardInterrupt:
            print('\n\033[33m[*]正在停止并发任务...\033[0m')
            self.is_running = False

        # 先输出200状态的结果
        for result in results_200:
            status_color = '\033[32m' if result['status'] == 200 else '\033[33m'
            waf_str = ','.join(result['waf']) if result['waf'] else ''
            waf_color = '\033[35m' if waf_str else '\033[0m'
            # 处理中文编码
            title_display = result['title'][:45].ljust(45)
            try:
                print(f"{status_color}{str(result['status']):<8}\033[0m "
                      f"{result['length']:<8} "
                      f"{waf_color}{waf_str:<15}\033[0m "
                      f"\033[32m{title_display}\033[0m {result['url']}")
            except UnicodeEncodeError:
                # 标题包含无法编码的字符时，使用ASCII替代
                title_safe = result['title'].encode('gbk', errors='replace').decode('gbk')[:45].ljust(45)
                print(f"{status_color}{str(result['status']):<8}\033[0m "
                      f"{result['length']:<8} "
                      f"{waf_color}{waf_str:<15}\033[0m "
                      f"\033[32m{title_safe}\033[0m {result['url']}")

        # 再输出其他结果
        for result in results_other:
            status_color = '\033[33m' if result['status'] not in ('TIMEOUT', 'ERROR') else '\033[31m'
            waf_str = ','.join(result['waf']) if result['waf'] else ''
            title_display = result['title'][:45].ljust(45)
            try:
                print(f"{status_color}{str(result['status']):<8}\033[0m "
                      f"{result['length']:<8} "
                      f"{waf_str:<15} "
                      f"{title_display} {result['url']}")
            except UnicodeEncodeError:
                title_safe = result['title'].encode('gbk', errors='replace').decode('gbk')[:45].ljust(45)
                print(f"{status_color}{str(result['status']):<8}\033[0m "
                      f"{result['length']:<8} "
                      f"{waf_str:<15} "
                      f"{title_safe} {result['url']}")

        elapsed = time.time() - start_time
        print("\033[36m" + "=" * 110 + "\033[0m")
        print(f"\033[32m[*]检测完成! 总耗时: {elapsed:.2f}s | 平均: {elapsed/len(url_list):.2f}s/URL\033[0m")
        print(f"\033[32m    200状态: {self.stats['200']} | 成功: {self.stats['success']} | 失败: {self.stats['failed']}\033[0m")

        # 统计WAF
        waf_stats = defaultdict(int)
        for result in self.results:
            for waf in result['waf']:
                waf_stats[waf] += 1
        if waf_stats:
            print(f"\033[35m[*]检测到的WAF统计:\033[0m")
            for waf, count in sorted(waf_stats.items(), key=lambda x: x[1], reverse=True):
                print(f"    - {waf}: {count}个URL")

    def export_results(self):
        """导出结果到文件"""
        if not self.output_file or not self.results:
            return

        # 只保存状态码为200的结果
        results_200 = [r for r in self.results if r.get('status') == 200]

        try:
            # 根据扩展名选择格式
            if self.output_file.endswith('.json'):
                with open(self.output_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'timestamp': datetime.now().isoformat(),
                        'target': self.url,
                        'max_depth': self.max_depth,
                        'stats': dict(self.stats),
                        'total_200': len(results_200),
                        'results': results_200
                    }, f, ensure_ascii=False, indent=2)
            elif self.output_file.endswith('.csv'):
                with open(self.output_file, 'w', encoding='utf-8', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=['url', 'status', 'title', 'length', 'waf'])
                    writer.writeheader()
                    for result in results_200:
                        result_copy = result.copy()
                        result_copy['waf'] = ','.join(result_copy['waf'])
                        writer.writerow(result_copy)
            else:
                # 默认JSON
                filename = self.output_file if '.' in self.output_file else self.output_file + '.json'
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump({
                        'timestamp': datetime.now().isoformat(),
                        'target': self.url,
                        'max_depth': self.max_depth,
                        'stats': dict(self.stats),
                        'total_200': len(results_200),
                        'results': results_200
                    }, f, ensure_ascii=False, indent=2)

            print(f"\033[32m[+]结果已导出到: {self.output_file} (共{len(results_200)}条200状态记录)\033[0m")

        except Exception as e:
            print(f"\033[31m[!]导出失败: {e}\033[0m")

    def main(self):
        try:
            self.print_menu()
            print(f"\033[33m[*]开始递归爬取，最大深度: {self.max_depth}\033[0m")
            print(f"\033[33m[*]按 Ctrl+C 可随时停止\033[0m")
            print()

            urls = self.find_urls_recursive(self.url)
            unique_urls = list(set(urls) | {self.url})

            print()
            if self.is_running:
                print(f"\033[33m[*]递归完成! 共发现 {len(unique_urls)} 个唯一URL\033[0m")
                print()
                self.check_url_list_concurrent(unique_urls)
            else:
                print(f"\033[33m[*]爬取被中断，已发现 {len(unique_urls)} 个URL\033[0m")
                if unique_urls:
                    print(f"\033[33m[*]正在保存已完成的检测结果...\033[0m")
                    self.check_url_list_concurrent(unique_urls)

            self.export_results()
            self.session.close()

            if not self.is_running:
                print('\n\033[32m[+]程序已安全退出，结果已保存\033[0m')

        except KeyboardInterrupt:
            print('\n\033[33m[*]正在安全退出...\033[0m')
            self.is_running = False
            self.export_results()
            self.session.close()
            print('\n\033[32m[+]程序已安全退出，结果已保存\033[0m')

if __name__ == '__main__':
    try:
        UrlHunter().main()
    except (KeyboardInterrupt, EOFError):
        print('\n\033[32m[+]程序已退出\033[0m')
    except Exception as e:
        print(f'\n\033[31m[!]程序异常: {e}\033[0m')
