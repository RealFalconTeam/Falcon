import flet as ft
import socket
import asyncio
import ipaddress
import platform
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor
import uuid
import threading
import time

import DBMS.db_conector


class IPScannerPage(ft.View):
    def __init__(self, page: ft.Page):
        super().__init__()
        self.page_ref = page
        self.devices = []
        self.scanning = False
        self.executor = ThreadPoolExecutor(max_workers=100)
        self.auto_scan_task = None
        self.scan_results = {
            "scan_time": None,
            "network_range": None,
            "total_ips_scanned": 0,
            "active_devices": [],
            "device_count": 0
        }

        self.scroll = ft.ScrollMode.AUTO
        self.padding = 20
        self.bgcolor = ft.Colors.BLACK
        self.appbar = ft.AppBar(
            title=ft.Text("اسکنر شبکه - لوکال", size=20, weight=ft.FontWeight.BOLD),
            center_title=False,
            bgcolor=ft.Colors.GREY_900,
            leading=ft.IconButton(icon=ft.Icons.ARROW_BACK, on_click=self.go_back),
            actions=[
                ft.IconButton(ft.Icons.REFRESH, on_click=self.refresh_scan),
                ft.IconButton(ft.Icons.INFO_OUTLINE, on_click=self.show_help),
                ft.IconButton(ft.Icons.PICTURE_AS_PDF, on_click=self.show_scan_report),
                ft.IconButton(ft.Icons.TIMER, on_click=self.toggle_auto_scan),
            ]
        )

        self.build_ui()
        self.controls = [self.main_layout]

    def build_ui(self):
        local_ip, network_range = self.get_local_ip_and_network()

        status_bar = ft.Container(
            content=ft.Row([
                ft.Icon(ft.Icons.WIFI, color=ft.Colors.GREEN_400, size=20),
                ft.Text(f"آیپی لوکال: {local_ip}", size=13, color=ft.Colors.GREY_400),
                ft.Text("•", color=ft.Colors.GREY_600),
                ft.Text(f"محدوده شبکه: {network_range}", size=13, color=ft.Colors.GREY_400),
            ]),
            padding=10, bgcolor=ft.Colors.GREY_900, border_radius=10
        )

        self.status_text = ft.Text("⚡ آماده اسکن شبکه لوکال", size=14, color=ft.Colors.GREY_400)
        self.auto_scan_status = ft.Text("", size=12, color=ft.Colors.GREEN_400)

        self.search_field = ft.TextField(
            hint_text="محدوده شبکه را وارد کنید (مثال: 192.168.1.0/24)",
            value=network_range,
            bgcolor=ft.Colors.GREY_900,
            border_color=ft.Colors.GREY_800,
            color=ft.Colors.WHITE,
            text_size=14,
            expand=True,
            text_align=ft.TextAlign.RIGHT,
        )

        scan_button = ft.ElevatedButton(
            "🔍 شروع اسکن محلی", icon=ft.Icons.SEARCH,
            bgcolor=ft.Colors.BLUE_700, color=ft.Colors.WHITE,
            on_click=self.on_scan_click,
        )

        self.progress_bar = ft.ProgressBar(
            width=float('inf'), height=8, value=0,
            color=ft.Colors.BLUE_400, bgcolor=ft.Colors.GREY_800, visible=True
        )

        self.progress_percent_text = ft.Text("", size=12, color=ft.Colors.BLUE_400, visible=True)
        self.device_count_text = ft.Text("۰", size=20, weight=ft.FontWeight.BOLD, color=ft.Colors.BLUE_400)

        stats_row = ft.Container(
            content=ft.Row([
                ft.Icon(ft.Icons.DEVICES, color=ft.Colors.GREY_400, size=20),
                ft.Text("دستگاه‌های پیدا شده:", size=14, color=ft.Colors.GREY_400),
                self.device_count_text,
                ft.Container(expand=True),
                ft.Column([
                    self.status_text,
                    self.auto_scan_status,
                ], spacing=0, alignment=ft.MainAxisAlignment.CENTER),
            ]),
            padding=ft.padding.symmetric(vertical=10),
        )

        self.devices_listview = ft.ListView(expand=True, spacing=8, auto_scroll=True)

        self.main_layout = ft.Column([
            status_bar,
            ft.Row([self.search_field, scan_button], spacing=10),
            ft.Divider(height=5, color=ft.Colors.TRANSPARENT),
            self.progress_bar,
            self.progress_percent_text,
            stats_row,
            ft.Divider(height=5, color=ft.Colors.GREY_900),
            self.devices_listview,
        ], expand=True, spacing=10)

    def did_mount(self):
        self.page_ref.run_task(self.auto_scan)
        self.start_auto_scan_timer()

    def will_unmount(self):
        self.stop_auto_scan_timer()

    def start_auto_scan_timer(self):

        async def auto_scan_loop():
            while True:
                await asyncio.sleep(600)
                if not self.scanning and self.page_ref:
                    self.auto_scan_status.value = "🔄 اسکن خودکار در حال انجام..."
                    self.auto_scan_status.color = ft.Colors.BLUE_400
                    self.page_ref.update()

                    network = self.search_field.value if self.search_field.value else "192.168.1.0/24"
                    await self.start_scan(network)

                    self.auto_scan_status.value = "✅ اسکن خودکار انجام شد"
                    self.auto_scan_status.color = ft.Colors.GREEN_400
                    self.page_ref.update()

                    await asyncio.sleep(3)
                    if not self.scanning:
                        self.auto_scan_status.value = "⏱️ اسکن خودکار: هر 10 دقیقه"
                        self.page_ref.update()

        self.auto_scan_task = asyncio.create_task(auto_scan_loop())

    def stop_auto_scan_timer(self):
        if self.auto_scan_task:
            self.auto_scan_task.cancel()
            self.auto_scan_task = None

    def toggle_auto_scan(self, e):
        if self.auto_scan_task and not self.auto_scan_task.done():
            self.stop_auto_scan_timer()
            self.auto_scan_status.value = "❌ اسکن خودکار غیرفعال"
            self.auto_scan_status.color = ft.Colors.RED_400
            e.control.icon = ft.Icons.TIMER_OFF
        else:
            self.start_auto_scan_timer()
            self.auto_scan_status.value = "✅ اسکن خودکار فعال (هر 10 دقیقه)"
            self.auto_scan_status.color = ft.Colors.GREEN_400
            e.control.icon = ft.Icons.TIMER

        self.page_ref.update()

        async def clear_message():
            await asyncio.sleep(3)
            if not self.scanning and self.auto_scan_task and not self.auto_scan_task.done():
                self.auto_scan_status.value = "⏱️ اسکن خودکار: هر 10 دقیقه"
                self.page_ref.update()

        self.page_ref.run_task(clear_message)

    def go_back(self, e):
        if len(self.page_ref.views) > 1:
            self.page_ref.views.pop()
            self.page_ref.update()

    def refresh_scan(self, e):
        if not self.scanning:
            self.on_scan_click(None)

    def on_scan_click(self, e):
        if not self.scanning:
            network = self.search_field.value if self.search_field.value else "192.168.1.0/24"
            self.page_ref.run_task(self.start_scan, network)

    async def auto_scan(self):
        await asyncio.sleep(1)
        if not self.scanning:
            network = self.search_field.value if self.search_field.value else "192.168.1.0/24"
            await self.start_scan(network)

    def show_help(self, e):
        help_text = """📖 **راهنمای اسکنر شبکه**

━━━━━━━━━━━━━━━━━━━━━━
🔍 **نحوه کار:**
• اسکن تمام آیپی‌های ۱ تا ۲۵۴
• بررسی پورت‌های باز (۸۰,۴۴۳,۲۲,۴۴۵,...)
• استفاده از کش ARP و ICMP برای تشخیص

━━━━━━━━━━━━━━━━━━━━━━
💡 **نکات:**
• برای نتیجه بهتر به عنوان مدیر اجرا کنید
• فایروال را موقتاً غیرفعال کنید
• مطمئن شوید دستگاه‌های دیگر متصل هستند

━━━━━━━━━━━━━━━━━━━━━━
🎯 **پورت‌های رایج:**
• ۸۰/۴۴۳ - سرور وب
• ۲۲ - SSH
• ۴۴۵ - اشتراک ویندوز
• ۳۳۸۹ - دسکتاپ راه دور
• ۵۹۰۰ - VNC

━━━━━━━━━━━━━━━━━━━━━━
⏱️ **اسکن خودکار:**
• هر ۱۰ دقیقه یکبار به صورت خودکار اسکن می‌شود
• با کلیک روی دکمه تایمر می‌توانید آن را فعال/غیرفعال کنید"""

        dialog = ft.AlertDialog(
            title=ft.Text("راهنما و اطلاعات", weight=ft.FontWeight.BOLD),
            content=ft.Container(content=ft.Text(help_text, size=13), width=450, padding=10),
            actions=[ft.TextButton("بستن", on_click=lambda e: self.close_dialog(dialog))],
            bgcolor=ft.Colors.GREY_900,
        )
        self.page_ref.dialog = dialog
        dialog.open = True
        self.page_ref.update()

    def show_scan_report(self, e):
        if not self.scan_results["active_devices"]:
            self.show_notification("هنوز اسکنی انجام نشده است!")
            return

        report_text = f"""📊 **گزارش کامل اسکن شبکه**

━━━━━━━━━━━━━━━━━━━━━━
⏰ **زمان اسکن:** {self.scan_results['scan_time']}
🌐 **محدوده شبکه:** {self.scan_results['network_range']}
📊 **تعداد آیپی‌های اسکن شده:** {self.scan_results['total_ips_scanned']}
✅ **دستگاه‌های فعال:** {self.scan_results['device_count']}

━━━━━━━━━━━━━━━━━━━━━━
📡 **لیست کامل دستگاه‌ها:**

"""
        for idx, device in enumerate(self.scan_results['active_devices'], 1):
            report_text += f"{idx}. {device['hostname']}\n"
            report_text += f"   └ آیپی: {device['ip']}\n"
            report_text += f"   └ مک آدرس: {device['mac_address']}\n"
            report_text += f"   └ پورت‌های باز: {', '.join(device['open_ports'])}\n\n"

        dialog = ft.AlertDialog(
            title=ft.Text("گزارش اسکن", weight=ft.FontWeight.BOLD),
            content=ft.Container(content=ft.Text(report_text, size=12, selectable=True), width=500, height=400,
                                 padding=10),
            actions=[
                ft.TextButton("بستن", on_click=lambda e: self.close_dialog(dialog)),
                ft.TextButton("ذخیره در کلیپ‌بورد", on_click=lambda e: self.copy_report_to_clipboard(report_text)),
            ],
            bgcolor=ft.Colors.GREY_900,
        )
        self.page_ref.dialog = dialog
        dialog.open = True
        self.page_ref.update()

    def copy_report_to_clipboard(self, report_text):
        try:
            if hasattr(self.page_ref, 'set_clipboard'):
                self.page_ref.set_clipboard(report_text)
            elif hasattr(self.page_ref, 'window') and hasattr(self.page_ref.window, 'set_clipboard'):
                self.page_ref.window.set_clipboard(report_text)
            else:
                try:
                    import pyperclip
                    pyperclip.copy(report_text)
                except ImportError:
                    self.show_notification("خطا: کتابخانه pyperclip نصب نیست")
                    return
            self.show_notification("گزارش در کلیپ‌بورد کپی شد!")
        except Exception as e:
            print(f"Clipboard error: {e}")
            self.show_notification("خطا در کپی گزارش")

    def get_mac_address(self, ip):
        try:
            system = platform.system().lower()

            if system == 'windows':
                result = subprocess.run(
                    ['arp', '-a', ip],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    creationflags=0x08000000 if system == 'windows' else 0
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        mac_pattern = r'([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})'
                        mac_match = re.search(mac_pattern, line)
                        if mac_match:
                            return mac_match.group(0)
            else:
                result = subprocess.run(
                    ['arp', '-n', ip],
                    capture_output=True,
                    text=True,
                    timeout=3
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line and 'ether' in line.lower():
                        mac_pattern = r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})'
                        mac_match = re.search(mac_pattern, line)
                        if mac_match:
                            return mac_match.group(0)

            subprocess.run(['ping', '-n', '1', '-w', '500', ip], capture_output=True, timeout=2)
            time.sleep(0.5)

            if system == 'windows':
                result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=2)
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        mac_pattern = r'([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})'
                        mac_match = re.search(mac_pattern, line)
                        if mac_match:
                            return mac_match.group(0)

            return "ناشناس"

        except Exception as e:
            print(f"Error getting MAC for {ip}: {e}")
            return "ناشناس"

    def get_system_info(self, ip):
        try:
            system = platform.system().lower()
            result = subprocess.run(
                ['ping', '-n', '1', '-w', '1000', ip] if system == 'windows' else ['ping', '-c', '1', '-W', '1', ip],
                capture_output=True,
                text=True,
                timeout=3
            )

            output = result.stdout.upper()

            ttl_match = re.search(r'TTL[=:](\d+)', output)
            if ttl_match:
                ttl = int(ttl_match.group(1))
                if ttl <= 64:
                    return "لینوکس/یونیکس/مک"
                elif ttl <= 128:
                    return "ویندوز"
                elif ttl <= 255:
                    return "سیسکو/اندروید"

            try:
                hostname = socket.gethostbyaddr(ip)[0].lower()
                if 'android' in hostname:
                    return "اندروید"
                elif 'iphone' in hostname or 'ipad' in hostname:
                    return "iOS"
                elif 'linux' in hostname:
                    return "لینوکس"
                elif 'windows' in hostname:
                    return "ویندوز"
            except:
                pass

            return "نامشخص"

        except:
            return "نامشخص"

    def get_open_ports_list(self, ip):
        open_ports = []
        common_ports = [80, 443, 22, 23, 21, 25, 445, 139, 3389, 8080, 3306, 5432, 5900]

        for port in common_ports[:8]: 
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5) 
                result = sock.connect_ex((ip, port))
                sock.close()
                if result == 0:
                    port_names = {80: "HTTP", 443: "HTTPS", 22: "SSH", 445: "SMB",
                                  3389: "RDP", 21: "FTP", 23: "Telnet", 8080: "Proxy"}
                    port_name = port_names.get(port, str(port))
                    open_ports.append(port_name)
            except:
                continue

        return open_ports if open_ports else ["هیچکدام"]

    def get_local_ip_and_network(self):
        local_ip = "127.0.0.1"

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
        except:
            try:
                hostname = socket.gethostname()
                local_ip = socket.gethostbyname(hostname)
            except:
                pass

        if local_ip.startswith('192.168.'):
            network_parts = local_ip.split('.')
            network_prefix = '.'.join(network_parts[:3])
            network_range = f"{network_prefix}.0/24"
        elif local_ip.startswith('10.'):
            network_parts = local_ip.split('.')
            network_prefix = '.'.join(network_parts[:1])
            network_range = f"{network_prefix}.0.0.0/8"
        elif local_ip.startswith('172.'):
            network_parts = local_ip.split('.')
            network_prefix = '.'.join(network_parts[:2])
            network_range = f"{network_prefix}.0.0/12"
        else:
            network_range = "192.168.1.0/24"
            local_ip = "192.168.1.1"

        return local_ip, network_range

    def check_device_alive(self, ip):
        try:
            system = platform.system().lower()
            if system == 'windows':
                result = subprocess.run(
                    ['ping', '-n', '1', '-w', '500', ip],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    creationflags=0x08000000
                )
                if 'TTL=' in result.stdout.upper() or 'reply from' in result.stdout.lower():
                    return True
            else:
                result = subprocess.run(
                    ['ping', '-c', '1', '-W', '1', ip],
                    capture_output=True,
                    text=True,
                    timeout=2
                )
                if result.returncode == 0:
                    return True

            try:
                if system == 'windows':
                    result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=1)
                    if ip in result.stdout and (
                            'dynamic' in result.stdout.lower() or 'static' in result.stdout.lower()):
                        return True
                else:
                    result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True, timeout=1)
                    if ip in result.stdout and 'ether' in result.stdout.lower():
                        return True
            except:
                pass

            for port in [80, 443, 22, 445]:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.2)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    if result == 0:
                        return True
                except:
                    continue

            return False

        except Exception:
            return False

    async def is_host_alive(self, ip):
        loop = asyncio.get_event_loop()
        is_alive = await loop.run_in_executor(self.executor, self.check_device_alive, ip)
        return ip, is_alive

    async def get_hostname_local(self, ip):
        try:
            loop = asyncio.get_event_loop()
            hostname = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
            name = hostname[0].split('.')[0]
            if name and len(name) > 0 and name != ip:
                return name
        except:
            pass

        if platform.system().lower() == 'windows':
            try:
                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(
                    None,
                    lambda: subprocess.run(
                        f'nbtstat -A {ip}',
                        capture_output=True,
                        text=True,
                        timeout=2,
                        shell=True
                    )
                )
                if result.stdout:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if '<00>' in line and 'UNIQUE' in line:
                            parts = line.split()
                            if len(parts) >= 1:
                                name = parts[0].strip()
                                if name and name != ip:
                                    return name
            except:
                pass

        mac = self.get_mac_address(ip)
        if mac != "ناشناس" and mac != "۰۲:۰۰:۰۰:۰۰:۰۰:۰۰":
            mac_prefix = mac[:8].upper()
            known_brands = {
                '00:11:22': 'Cisco',
                '00:14:22': 'Dell',
                '00:16:CB': 'HP',
                '00:1A:2B': 'Intel',
                '00:1E:4F': 'TP-Link',
                '00:25:9C': 'Huawei',
                '8C:BE:BE': 'Apple',
                'F0:18:98': 'Apple',
                'B8:27:EB': 'Raspberry Pi'
            }
            for prefix, brand in known_brands.items():
                if mac.startswith(prefix):
                    return brand

        return "دستگاه ناشناس"

    def add_device_to_list(self, device_info):
        device_icon = ft.Icons.COMPUTER
        if 'android' in device_info['hostname'].lower():
            device_icon = ft.Icons.PHONE_ANDROID
        elif 'iphone' in device_info['hostname'].lower() or 'ipad' in device_info['hostname'].lower():
            device_icon = ft.Icons.PHONE_IPHONE
        elif 'raspberry' in device_info['hostname'].lower():
            device_icon = ft.Icons.DEVELOPER_BOARD

        device_card = ft.Container(
            content=ft.Column([
                ft.Row([
                    ft.Icon(device_icon, color=ft.Colors.GREEN_400, size=24),
                    ft.Column([
                        ft.Text(device_info['hostname'], size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                        ft.Text(device_info['ip'], size=13, color=ft.Colors.GREY_400),
                        ft.Text(f"{device_info['mac_address']}", size=11, color=ft.Colors.GREY_500) if device_info[
                                                                                                               'mac_address'] != "ناشناس" else ft.Text(
                            "", size=0),
                    ], spacing=3),
                    ft.Container(expand=True),
                    ft.Container(
                        content=ft.Text("فعال", size=11, color=ft.Colors.GREEN_400),
                        padding=ft.padding.only(left=10, right=10, top=5, bottom=5),
                        bgcolor=ft.Colors.GREEN_900, border_radius=10
                    ),
                ]),
                ft.Divider(height=1, color=ft.Colors.GREY_800),
                ft.Row([
                    ft.IconButton(
                        icon=ft.Icons.STORAGE, tooltip="بررسی پورت‌های باز",
                        icon_color=ft.Colors.BLUE_400,
                        on_click=lambda e, i=device_info['ip']: self.page_ref.run_task(self.check_ports_local, i)
                    ),
                    ft.IconButton(
                        icon=ft.Icons.INFO, tooltip="اطلاعات بیشتر",
                        icon_color=ft.Colors.PURPLE_400,
                        on_click=lambda e, d=device_info: self.show_device_details(d)
                    ),
                    ft.IconButton(
                        icon=ft.Icons.COPY, tooltip="کپی آیپی",
                        icon_color=ft.Colors.GREY_400,
                        on_click=lambda e, i=device_info['ip']: self.copy_ip_correct(i)
                    ),
                ], alignment=ft.MainAxisAlignment.START, spacing=10),
            ], spacing=10),
            padding=15, bgcolor=ft.Colors.GREY_900,
            border_radius=12, border=ft.border.all(1, ft.Colors.GREY_800),
            margin=ft.margin.only(bottom=10),
        )

        self.devices_listview.controls.append(device_card)
        self.page_ref.update()

    def show_device_details(self, device):
        details_text = f"""📡 **جزئیات کامل دستگاه**

━━━━━━━━━━━━━━━━━━━━━━
🌐 **آیپی:** {device['ip']}
💻 **نام دستگاه:** {device['hostname']}
🔢 **مک آدرس:** {device['mac_address']}
💻 **سیستم عامل:** {device['system_info']}
📊 **وضعیت:** فعال
🏠 **شبکه:** لوکال

━━━━━━━━━━━━━━━━━━━━━━
🔌 **پورت‌های باز:**
{chr(10).join([f"  • {port}" for port in device['open_ports']])}

━━━━━━━━━━━━━━━━━━━━━━
⚡ **اقدامات سریع:**
• وب: http://{device['ip']}
• SSH: ssh {device['ip']}
• RDP: {device['ip']}:3389
• اشتراک فایل: \\\\{device['ip']}

💡 **نکته:** برخی دستگاه‌ها ممکن است پورت‌های خود را پنهان کرده باشند"""

        dialog = ft.AlertDialog(
            title=ft.Text("اطلاعات دستگاه", weight=ft.FontWeight.BOLD),
            content=ft.Container(content=ft.Text(details_text, selectable=True, size=13), width=500, padding=15),
            actions=[
                ft.TextButton("بستن", on_click=lambda e: self.close_dialog(dialog)),
                ft.TextButton("بررسی پورت‌ها",
                              on_click=lambda e: self.page_ref.run_task(self.check_ports_local, device['ip'])),
            ],
            bgcolor=ft.Colors.GREY_900,
        )
        self.page_ref.dialog = dialog
        dialog.open = True
        self.page_ref.update()

    async def scan_local_network(self, network_cidr):
        try:
            import time
            start_time = time.time()

            my_ip = self.get_local_ip_and_network()[0]
            network = ipaddress.ip_network(network_cidr, strict=False)
            hosts = list(network.hosts())

            if len(hosts) > 254:
                hosts = hosts[:254]

            total_hosts = len(hosts)
            self.progress_bar.value = 0
            self.progress_percent_text.value = f"اسکن {total_hosts} آیپی محلی..."
            self.page_ref.update()

            active_devices = []
            found_count = 0
            batch_size = 20 

            for i in range(0, total_hosts, batch_size):
                if not self.scanning:
                    break

                batch = hosts[i:i + batch_size]
                tasks = [self.is_host_alive(str(ip)) for ip in batch]
                results = await asyncio.gather(*tasks)

                for ip, is_alive in results:
                    if is_alive and ip != my_ip:
                        hostname = await self.get_hostname_local(ip)
                        mac_address = await asyncio.get_event_loop().run_in_executor(
                            self.executor, self.get_mac_address, ip
                        )
                        system_info = await asyncio.get_event_loop().run_in_executor(
                            self.executor, self.get_system_info, ip
                        )
                        open_ports = await asyncio.get_event_loop().run_in_executor(
                            self.executor, self.get_open_ports_list, ip
                        )

                        device_info = {
                            'ip': ip,
                            'hostname': hostname,
                            'mac_address': mac_address,
                            'system_info': system_info,
                            'open_ports': open_ports,
                            'status': 'active'
                        }

                        active_devices.append(device_info)
                        found_count += 1
                        self.add_device_to_list(device_info)
                        self.devices.append(device_info)

                        self.device_count_text.value = str(found_count)
                        self.status_text.value = f"پیدا شد {found_count} دستگاه..."
                        self.page_ref.update()

                progress = (i + len(batch)) / total_hosts
                self.progress_bar.value = progress
                self.progress_percent_text.value = f"پیشرفت: {i + len(batch)}/{total_hosts} - پیدا شد: {found_count}"
                self.page_ref.update()

            self.scan_results = {
                "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "network_range": network_cidr,
                "total_ips_scanned": total_hosts,
                "active_devices": active_devices,
                "device_count": found_count
            }

            return active_devices

        except Exception as e:
            print(f"Scan error: {e}")
            return []

    async def check_ports_local(self, ip):
        common_ports = {
            80: "HTTP - وب سرور",
            443: "HTTPS - وب سرور امن",
            22: "SSH - دسترسی خط فرمان",
            23: "Telnet - دسترسی قدیمی",
            21: "FTP - انتقال فایل",
            25: "SMTP - ایمیل",
            445: "SMB - اشتراک فایل ویندوز",
            139: "NetBIOS - سرویس شبکه",
            3389: "RDP - دسکتاپ راه دور",
            8080: "HTTP Proxy - پروکسی وب",
            3306: "MySQL - دیتابیس",
            5432: "PostgreSQL - دیتابیس",
            5900: "VNC - کنترل از راه دور",
            5800: "VNC HTTP - کنترل از راه دور وب"
        }

        open_ports = []

        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                sock.close()
                if result == 0:
                    open_ports.append(f"  پورت {port}: {service}")
            except:
                continue

        if open_ports:
            ports_text = "\n".join(open_ports)
            message = f"🔓 **پورت‌های باز در {ip}**\n\n{ports_text}\n\n💡 این سرویس‌ها در دسترس هستند"
        else:
            message = f"🔒 **هیچ پورت بازی یافت نشد** در {ip}\n\n🛡️ احتمالاً دستگاه توسط فایروال محافظت می‌شود یا پورت‌های رایج بسته هستند"

        dialog = ft.AlertDialog(
            title=ft.Text("نتایج اسکن پورت", weight=ft.FontWeight.BOLD),
            content=ft.Container(content=ft.Text(message, size=13), width=400, padding=10),
            actions=[ft.TextButton("بستن", on_click=lambda e: self.close_dialog(dialog))],
            bgcolor=ft.Colors.GREY_900,
        )
        self.page_ref.dialog = dialog
        dialog.open = True
        self.page_ref.update()

    def close_dialog(self, dialog):
        dialog.open = False
        self.page_ref.update()

    def copy_ip_correct(self, ip):
        try:
            if hasattr(self.page_ref, 'set_clipboard'):
                self.page_ref.set_clipboard(ip)
                self.show_notification(f"✓ آیپی {ip} در کلیپ‌بورد کپی شد")
                return
            elif hasattr(self.page_ref, 'window') and hasattr(self.page_ref.window, 'set_clipboard'):
                self.page_ref.window.set_clipboard(ip)
                self.show_notification(f"✓ آیپی {ip} در کلیپ‌بورد کپی شد")
                return
            else:
                try:
                    import pyperclip
                    pyperclip.copy(ip)
                    self.show_notification(f"✓ آیپی {ip} در کلیپ‌بورد کپی شد")
                    return
                except ImportError:
                    pass
                except:
                    pass

            self.show_notification("خطا در کپی آیپی")
        except Exception as e:
            print(f"Copy error: {e}")
            self.show_notification("خطا در کپی آیپی")

    def show_notification(self, message):
        snack = ft.SnackBar(content=ft.Text(message), bgcolor=ft.Colors.BLUE_900, duration=3000)
        self.page_ref.overlay.append(snack)
        snack.open = True
        self.page_ref.update()

    async def start_scan(self, network_cidr):
        if self.scanning or not self.page_ref:
            return

        self.scanning = True
        self.devices = []

        self.progress_bar.value = 0
        self.status_text.value = "🔄 در حال اسکن شبکه محلی..."
        self.status_text.color = ft.Colors.BLUE_400
        self.device_count_text.value = "۰"

        self.devices_listview.controls.clear()
        self.page_ref.update()

        try:
            active_devices = await self.scan_local_network(network_cidr)

            if active_devices:
                self.status_text.value = f"✅ اسکن کامل شد - {len(active_devices)} دستگاه پیدا شد"
                self.status_text.color = ft.Colors.GREEN_400
                self.show_notification(f"{len(active_devices)} دستگاه در شبکه محلی پیدا شد")

                try:
                    DBMS.db_conector.add_ip_open(self.scan_results)
                except Exception as db_err:
                    print(f"Database error: {db_err}")
            else:
                if not self.scanning:
                    return

                self.devices_listview.controls.clear()
                self.devices_listview.controls.append(
                    ft.Container(
                        content=ft.Column([
                            ft.Icon(ft.Icons.SENTIMENT_DISSATISFIED, size=50, color=ft.Colors.GREY_500),
                            ft.Text("دستگاهی پیدا نشد", size=16, color=ft.Colors.GREY_400),
                            ft.Text(f"محدوده اسکن شده: {network_cidr}", size=12, color=ft.Colors.GREY_600),
                            ft.Text("\n🔧 راهنمایی:", size=12, weight=ft.FontWeight.BOLD, color=ft.Colors.GREY_400),
                            ft.Text("• دستگاه‌های دیگر را به شبکه متصل کنید", size=11, color=ft.Colors.GREY_500),
                            ft.Text("• فایروال را موقتاً غیرفعال کنید", size=11, color=ft.Colors.GREY_500),
                            ft.Text("• به عنوان مدیر اجرا کنید", size=11, color=ft.Colors.GREY_500),
                            ft.Text("• محدوده آیپی را بررسی کنید", size=11, color=ft.Colors.GREY_500),
                            ft.Text(f"\n💡 آیپی شما: {self.get_local_ip_and_network()[0]}", size=11,
                                    color=ft.Colors.BLUE_400),
                        ], horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=5),
                        padding=50,
                    )
                )
                self.status_text.value = "⚠️ دستگاهی پیدا نشد"
                self.status_text.color = ft.Colors.ORANGE_400

        except Exception as e:
            print(f"Error: {e}")
            self.show_notification(f"خطا: {str(e)}")

        finally:
            self.scanning = False
            self.progress_bar.value = 0
            self.progress_percent_text.value = ""
            self.page_ref.update()


def go_to_ip_scanner(page: ft.Page):
    page.views.append(IPScannerPage(page))
    page.update()
