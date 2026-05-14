import flet as ft
import subprocess
import json
import re
import os
import socket
import ipaddress
import asyncio
import platform
from datetime import datetime
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import sys

from Pages.IPscanerPage import IPScannerPage

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from DBMS import db_conector

    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    print("Warning: DBMS.db_conector not found. Database functions will be disabled.")

import flet as ft
import subprocess
import json
import re
import os
import socket
import ipaddress
import asyncio
import platform
from datetime import datetime
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import sys

from Pages.IPscanerPage import IPScannerPage

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from DBMS import db_conector

    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    print("Warning: DBMS.db_conector not found. Database functions will be disabled.")


class WindowsSecurityCore:
    def __init__(self):
        self.threats_found = []
        self.firewall_logs = []
        self.network_connections = []
        self.suspicious_processes = []
        self.security_logs = []
        self.scan_results = {}
        self.network_scan_results = []

        self.attack_db = {
            4625: {"name": "Brute Force Attack", "risk": "CRITICAL", "desc": "Multiple failed login attempts",
                   "mitre": "T1110"},
            4648: {"name": "Pass-the-Hash", "risk": "HIGH", "desc": "Explicit credentials used", "mitre": "T1550"},
            4672: {"name": "Privilege Escalation", "risk": "HIGH", "desc": "User assigned special privileges",
                   "mitre": "T1068"},
            4720: {"name": "Persistence Created", "risk": "HIGH", "desc": "New user account created", "mitre": "T1136"},
            4732: {"name": "Admin Group Addition", "risk": "CRITICAL", "desc": "User added to admin group",
                   "mitre": "T1098"},
            1102: {"name": "Log Tampering", "risk": "CRITICAL", "desc": "Security log cleared", "mitre": "T1070"},
            4688: {"name": "Suspicious Process", "risk": "MEDIUM", "desc": "New process executed", "mitre": "T1059"},
        }

        self.dangerous_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC",
            445: "SMB", 3389: "RDP", 1433: "SQL", 3306: "MySQL", 5900: "VNC"
        }

    def check_admin(self):
        try:
            return subprocess.run(["net", "session"], capture_output=True, shell=True).returncode == 0
        except:
            return False

    def get_security_logs(self):
        ps = """
        $events = Get-WinEvent -LogName 'Security' -MaxEvents 100 -ErrorAction SilentlyContinue
        $result = @()
        foreach ($event in $events) {
            $props = @()
            if ($event.Properties) { foreach ($p in $event.Properties) { $props += $p.Value } }
            $result += @{ 
                Id = $event.Id; 
                TimeCreated = $event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss"); 
                Properties = $props;
                Level = $event.LevelDisplayName;
                Message = $event.Message
            }
        }
        $result | ConvertTo-Json -Depth 3
        """
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=30)
            if r.stdout:
                data = json.loads(r.stdout)
                return data if isinstance(data, list) else [data] if data else []
        except Exception as e:
            print(f"Error getting security logs: {e}")
        return []

    def get_firewall_logs(self):
        path = r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
        logs = []
        try:
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f.readlines()[-150:]:
                        if not line.startswith('#') and line.strip():
                            logs.append(line.strip())
        except:
            pass
        return logs

    def get_network_connections(self):
        conns = []
        try:
            r = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=10)
            for line in r.stdout.split('\n')[4:]:
                match = re.match(r'\s*(\w+)\s+([\d\.]+):(\d+|\*)\s+([\d\.]+):(\d+|\*)\s+(\w+)\s+(\d+)', line)
                if match:
                    conns.append({'proto': match.group(1), 'local_ip': match.group(2), 'local_port': match.group(3),
                                  'foreign_ip': match.group(4), 'foreign_port': match.group(5), 'state': match.group(6),
                                  'pid': match.group(7)})
        except:
            pass
        return conns

    def get_suspicious_processes(self):
        susp = []
        names = ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe']
        try:
            r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10)
            for line in r.stdout.split('\n'):
                if not line.strip(): continue
                parts = line.strip('"').split('","')
                if len(parts) >= 2 and any(n in parts[0].lower() for n in names):
                    susp.append({'name': parts[0], 'pid': parts[1],
                                 'risk': 'HIGH' if parts[0].lower() in ['powershell.exe', 'cmd.exe'] else 'MEDIUM'})
        except:
            pass
        return susp

    def analyze_all(self):
        self.threats_found = []
        is_admin = self.check_admin()

        self.security_logs = self.get_security_logs()

        important_logs = []
        for log in self.security_logs:
            event_id = log.get('Id')
            if event_id in self.attack_db or event_id in [4624, 4634, 4688, 4689, 4656, 4663]:
                if event_id in self.attack_db:
                    info = self.attack_db[event_id]
                    self.threats_found.append({
                        'type': info['name'],
                        'severity': info['risk'],
                        'desc': info['desc'],
                        'time': log.get('TimeCreated', 'N/A'),
                        'mitre': info['mitre'],
                        'event_id': event_id
                    })
                important_logs.append(log)

        self.security_logs = important_logs

        self.firewall_logs = self.get_firewall_logs()
        self.network_connections = self.get_network_connections()
        self.suspicious_processes = self.get_suspicious_processes()

        dropped = sum(1 for l in self.firewall_logs if 'DROP' in l.upper())
        if dropped > 50:
            self.threats_found.append(
                {'type': 'Excessive Firewall Blocks', 'severity': 'MEDIUM',
                 'desc': f'{dropped} connections blocked',
                 'time': datetime.now().strftime("%Y-%m-%d %H:%M:%S")})

        result = {
            'threats': self.threats_found,
            'firewall_count': len(self.firewall_logs),
            'connections_count': len(self.network_connections),
            'suspicious_count': len(self.suspicious_processes),
            'is_admin': is_admin,
            'firewall_logs': self.firewall_logs[:20],
            'network_connections': self.network_connections[:30],
            'suspicious_processes': self.suspicious_processes,
            'security_logs': self.security_logs,
            'scan_timestamp': datetime.now().isoformat()
        }

        self.save_scan_results_to_json(result)
        self.save_to_database()

        return result

    def save_scan_results_to_json(self, results):

        formatted_security_logs = []
        for log in results.get('security_logs', [])[:50]:
            event_id = log.get('Id')
            is_suspicious = event_id in self.attack_db

            if is_suspicious or event_id in [4624, 4634, 4648, 4672, 4688, 4720, 4732, 1102]:
                formatted_security_logs.append({
                    'event_id': event_id,
                    'time': log.get('TimeCreated'),
                    'event_name': self.attack_db.get(event_id, {}).get('name', 'Event'),
                    'severity': self.attack_db.get(event_id, {}).get('risk', 'INFO'),
                    'mitre_id': self.attack_db.get(event_id, {}).get('mitre', ''),
                    'summary': (log.get('Message', '')[:150] if log.get('Message') else '')
                })

        formatted_connections = []
        for conn in results.get('network_connections', [])[:20]:
            formatted_connections.append({
                'proto': conn.get('proto'),
                'local_port': conn.get('local_port'),
                'foreign_ip': conn.get('foreign_ip'),
                'foreign_port': conn.get('foreign_port'),
                'state': conn.get('state'),
                'pid': conn.get('pid')
            })

        formatted_processes = []
        for proc in results.get('suspicious_processes', []):
            formatted_processes.append({
                'name': proc.get('name'),
                'pid': proc.get('pid'),
                'risk': proc.get('risk')
            })

        formatted_threats = []
        for threat in results.get('threats', []):
            formatted_threats.append({
                'type': threat.get('type'),
                'severity': threat.get('severity'),
                'desc': threat.get('desc'),
                'time': threat.get('time'),
                'mitre': threat.get('mitre', ''),
                'event_id': threat.get('event_id', '')
            })

        self.scan_results = {
            'scan_id': datetime.now().strftime('%Y%m%d_%H%M%S'),
            'timestamp': datetime.now().isoformat(),
            'system_info': {
                'os': platform.system(),
                'os_version': platform.version(),
                'hostname': socket.gethostname(),
                'is_admin': results.get('is_admin', False)
            },
            'threats': formatted_threats,
            'statistics': {
                'total_threats': len(results.get('threats', [])),
                'critical_threats': sum(1 for t in results.get('threats', []) if t.get('severity') == 'CRITICAL'),
                'high_threats': sum(1 for t in results.get('threats', []) if t.get('severity') == 'HIGH'),
                'firewall_blocks_count': results.get('firewall_count', 0),
                'active_connections': results.get('connections_count', 0),
                'suspicious_processes': results.get('suspicious_count', 0),
                'security_logs_analyzed': len(results.get('security_logs', [])),
                'suspicious_logs_found': len(formatted_security_logs)
            },
            'suspicious_security_logs': formatted_security_logs,
            'active_connections': formatted_connections,
            'suspicious_processes': formatted_processes,
            'network_scan_results': self.network_scan_results,
            'recommendations': self._generate_recommendations(results)
        }

        return self.scan_results

    def _generate_recommendations(self, results):
        recommendations = []

        if not results.get('is_admin', False):
            recommendations.append("برای مشاهده کامل لاگ‌های امنیتی، برنامه را با دسترسی Administrator اجرا کنید")

        threats = results.get('threats', [])
        if threats:
            critical_count = sum(1 for t in threats if t.get('severity') == 'CRITICAL')
            high_count = sum(1 for t in threats if t.get('severity') == 'HIGH')

            if critical_count > 0:
                recommendations.append(f"⚠️ {critical_count} تهدید بحرانی شناسایی شده - نیاز به بررسی فوری")
            if high_count > 0:
                recommendations.append(f"🔴 {high_count} تهدید با ریسک بالا شناسایی شده")

            # توصیه بر اساس نوع تهدید
            for threat in threats:
                if 'Brute Force' in threat.get('type', ''):
                    recommendations.append(
                        "🔑 حملات Brute Force شناسایی شده - تغییر رمز عبور و فعالسازی 2FA توصیه می‌شود")
                elif 'Privilege Escalation' in threat.get('type', ''):
                    recommendations.append("👑 تلاش برای افزایش دسترسی - بررسی کنید چه کاربری این عمل را انجام داده")
                elif 'Log Tampering' in threat.get('type', ''):
                    recommendations.append("📋 لاگ‌های امنیتی پاک شده‌اند - بررسی کنید چه کسی این کار را انجام داده")
                elif 'Admin Group Addition' in threat.get('type', ''):
                    recommendations.append("👥 کاربر جدید به گروه ادمین اضافه شده - بررسی هویت کاربر")

        if results.get('firewall_count', 0) == 0:
            recommendations.append("🛡️ فایروال ویندوز ممکن است غیرفعال باشد - فعالسازی آن توصیه می‌شود")

        if not recommendations:
            recommendations.append("✅ سیستم در وضعیت مناسب قرار دارد - به نظارت ادامه دهید")

        return recommendations

    def add_network_scan_results(self, network_results):
        self.network_scan_results.append(network_results)
        self.scan_results['network_scan_results'] = self.network_scan_results
        self.save_to_database()
        return self.scan_results

    def get_json_results(self):
        return json.dumps(self.scan_results, indent=2, ensure_ascii=False, default=str)

    def save_to_database(self):
        if DB_AVAILABLE:
            try:
                json_data = json.dumps(self.scan_results, indent=2, ensure_ascii=False, default=str)
                return db_conector.winsec(json_data)
            except Exception as e:
                print(f"Database error: {e}")
                return False
        return False

class SecurityDashboardPage(ft.View):
    def __init__(self, page: ft.Page):
        super().__init__()
        self.page_ref = page
        self.security = WindowsSecurityCore()
        self.analysis_result = None
        self.current_tab = 0

        self.appbar = ft.AppBar(
            title=ft.Text("🔒 ویندوز سکیوریتی", size=22, weight=ft.FontWeight.BOLD),
            bgcolor=ft.Colors.GREY_900,
            leading=ft.IconButton(ft.Icons.ARROW_BACK, on_click=self.go_back, tooltip="بازگشت"),
            actions=[
                ft.IconButton(ft.Icons.SECURITY, on_click=self.run_analysis, tooltip="اسکن امنیتی"),
                ft.IconButton(ft.Icons.WIFI, on_click=self.go_to_network_scanner, tooltip="اسکنر شبکه"),
                ft.IconButton(ft.Icons.REFRESH, on_click=self.refresh, tooltip="بروزرسانی"),
                ft.IconButton(ft.Icons.CODE, on_click=self.show_json_results, tooltip="مشاهده نتایج JSON"),
            ]
        )
        self.bgcolor = ft.Colors.BLACK
        self.padding = 20
        self.scroll = ft.ScrollMode.AUTO

        self.build_ui()
        self.controls = [self.main_layout]

        page.run_task(self.auto_analyze)

    def build_ui(self):
        self.stat_cards = ft.Row([
            self._stat_card("🖥️", "سیستم", "در حال بررسی...", ft.Colors.BLUE_400),
            self._stat_card("⚠️", "تهدیدات", "۰", ft.Colors.RED_400),
            self._stat_card("📋", "لاگ امنیتی", "۰", ft.Colors.PURPLE_400),
            self._stat_card("🔍", "پروسه", "۰", ft.Colors.ORANGE_400),
        ], alignment=ft.MainAxisAlignment.SPACE_EVENLY)

        self.threats_title = ft.Text("🚨 تهدیدات کشف شده در لاگ‌های امنیتی", size=18, weight=ft.FontWeight.BOLD)
        self.threats_list = ft.ListView(expand=True, spacing=8, auto_scroll=True)

        self.tab_buttons = ft.Row(
            [
                self._create_tab_button("📊 وضعیت کلی", 0, ft.Icons.DASHBOARD),
                self._create_tab_button("📜 لاگ‌های امنیتی", 1, ft.Icons.SECURITY),
                self._create_tab_button("🌐 اتصالات شبکه", 2, ft.Icons.NETWORK_WIFI),
            ],
            alignment=ft.MainAxisAlignment.CENTER,
            spacing=15,
        )

        self.status_tab_content = self._build_status_tab()
        self.security_logs_tab_content = self._build_security_logs_tab()
        self.connections_tab_content = self._build_connections_tab()

        self.current_content = ft.Container(
            content=self.status_tab_content,
            expand=True,
            padding=10,
            bgcolor=ft.Colors.GREY_900,
            border_radius=10,
        )

        self.main_layout = ft.Column([
            self.stat_cards,
            ft.Divider(height=15, color=ft.Colors.TRANSPARENT),
            self.threats_title,
            ft.Container(content=self.threats_list, height=250),
            ft.Divider(height=10, color=ft.Colors.GREY_900),
            self.tab_buttons,
            ft.Divider(height=10, color=ft.Colors.GREY_800),
            self.current_content,
        ], expand=True, spacing=10)

    def _create_tab_button(self, text, tab_index, icon):
        is_active = (tab_index == self.current_tab)
        btn = ft.Container(
            content=ft.Column([
                ft.Icon(icon, size=24, color=ft.Colors.WHITE if is_active else ft.Colors.GREY_400),
                ft.Text(text, size=13, weight=ft.FontWeight.BOLD,
                        color=ft.Colors.WHITE if is_active else ft.Colors.GREY_400),
            ], spacing=5, horizontal_alignment=ft.CrossAxisAlignment.CENTER),
            padding=ft.padding.symmetric(horizontal=20, vertical=12),
            border_radius=12,
            ink=True,
            on_click=lambda e, idx=tab_index: self.switch_tab(idx),
            bgcolor=ft.Colors.BLUE_700 if is_active else ft.Colors.GREY_800,
        )
        return btn

    def go_back(self, e):
        if len(self.page.views) > 1:
            self.page.views.pop()
            self.page.update()
        else:
            self.show_snack("❌ صفحه قبلی وجود ندارد")

    def switch_tab(self, tab_index):
        if self.current_tab == tab_index:
            return

        self.current_tab = tab_index

        for i, btn in enumerate(self.tab_buttons.controls):
            is_active = (i == tab_index)
            btn.bgcolor = ft.Colors.BLUE_700 if is_active else ft.Colors.GREY_800
            btn.content.controls[0].color = ft.Colors.WHITE if is_active else ft.Colors.GREY_400
            btn.content.controls[1].color = ft.Colors.WHITE if is_active else ft.Colors.GREY_400

        if tab_index == 0:
            self.current_content.content = self.status_tab_content
        elif tab_index == 1:
            self.current_content.content = self.security_logs_tab_content
        else:
            self.current_content.content = self.connections_tab_content

        self.current_content.update()
        self.page_ref.update()

    def _stat_card(self, icon, title, value, color):
        return ft.Container(
            content=ft.Column([
                ft.Text(icon, size=28),
                ft.Text(title, size=12, color=ft.Colors.GREY_400),
                ft.Text(value, size=20, weight=ft.FontWeight.BOLD, color=color),
            ], horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=5),
            padding=15,
            bgcolor=ft.Colors.GREY_900,
            border_radius=15,
            expand=True,
        )

    def _build_status_tab(self):
        self.status_text = ft.Text("", size=13, color=ft.Colors.GREY_400, selectable=True)
        return ft.Container(
            content=ft.Column([
                ft.Row([ft.Icon(ft.Icons.INFO, color=ft.Colors.BLUE_400),
                        ft.Text("گزارش امنیتی سیستم", size=16, weight=ft.FontWeight.BOLD)]),
                ft.Divider(height=5, color=ft.Colors.GREY_800),
                self.status_text,
            ], spacing=10),
            padding=15,
            expand=True,
        )

    def _build_security_logs_tab(self):
        self.security_logs_list = ft.ListView(expand=True, spacing=5, auto_scroll=True)
        return ft.Container(
            content=ft.Column([
                ft.Row([ft.Icon(ft.Icons.SECURITY, color=ft.Colors.BLUE_400),
                        ft.Text("لاگ‌های امنیتی ویندوز", size=16, weight=ft.FontWeight.BOLD)]),
                ft.Divider(height=5, color=ft.Colors.GREY_800),
                self.security_logs_list,
            ], spacing=10),
            padding=15,
            expand=True,
        )

    def _build_connections_tab(self):
        self.connections_list = ft.ListView(expand=True, spacing=5, auto_scroll=True)
        return ft.Container(
            content=ft.Column([
                ft.Row([ft.Icon(ft.Icons.NETWORK_WIFI, color=ft.Colors.GREEN_400),
                        ft.Text("اتصالات شبکه فعال", size=16, weight=ft.FontWeight.BOLD)]),
                ft.Divider(height=5, color=ft.Colors.GREY_800),
                self.connections_list,
            ], spacing=10),
            padding=15,
            expand=True,
        )

    async def auto_analyze(self):
        await asyncio.sleep(1)
        await self.run_analysis_async()

    async def run_analysis_async(self):
        result = await asyncio.get_event_loop().run_in_executor(None, self.security.analyze_all)
        self.analysis_result = result

        security_logs_count = len(result.get('security_logs', []))

        self.stat_cards.controls[0].content.controls[2].value = "ادمین" if result['is_admin'] else "کاربر عادی"
        self.stat_cards.controls[1].content.controls[2].value = str(len(result['threats']))
        self.stat_cards.controls[2].content.controls[2].value = str(security_logs_count)
        self.stat_cards.controls[3].content.controls[2].value = str(result['suspicious_count'])

        # نمایش تهدیدات
        self.threats_list.controls.clear()
        if result['threats']:
            for t in result['threats']:
                color = ft.Colors.RED_400 if t['severity'] == 'CRITICAL' else ft.Colors.ORANGE_400 if t[
                                                                                                          'severity'] == 'HIGH' else ft.Colors.YELLOW_400
                self.threats_list.controls.append(
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(ft.Icons.WARNING, color=color, size=20),
                            ft.Column([
                                ft.Text(f"{t['type']} (Event ID: {t.get('event_id', 'N/A')})",
                                        weight=ft.FontWeight.BOLD, size=13),
                                ft.Text(t['desc'], size=11, color=ft.Colors.GREY_400)
                            ], spacing=2),
                            ft.Container(expand=True),
                            ft.Container(
                                content=ft.Text(t['severity'], size=11, weight=ft.FontWeight.BOLD, color=color),
                                padding=ft.padding.symmetric(horizontal=8, vertical=3),
                                border_radius=10,
                                bgcolor=color if color == ft.Colors.RED_400 else ft.Colors.GREY_800,
                            ),
                            ft.Text(t['time'].split()[0] if len(t['time'].split()) > 0 else "N/A", size=10,
                                    color=ft.Colors.GREY_500),
                        ], spacing=10),
                        padding=10,
                        bgcolor=ft.Colors.GREY_900,
                        border_radius=8,
                    )
                )
        else:
            self.threats_list.controls.append(
                ft.Container(
                    content=ft.Row([
                        ft.Icon(ft.Icons.SHIELD, color=ft.Colors.GREEN_400, size=30),
                        ft.Text("✅ هیچ تهدیدی در لاگ‌های امنیتی یافت نشد!", color=ft.Colors.GREEN_400, size=14,
                                weight=ft.FontWeight.BOLD)
                    ], alignment=ft.MainAxisAlignment.CENTER),
                    padding=20,
                )
            )

        self.security_logs_list.controls.clear()
        if result.get('security_logs'):
            for log in result.get('security_logs', [])[:50]:
                event_id = log.get('Id')
                is_suspicious = event_id in self.security.attack_db
                color = ft.Colors.RED_400 if is_suspicious else ft.Colors.GREY_400
                icon = ft.Icons.WARNING if is_suspicious else ft.Icons.INFO

                self.security_logs_list.controls.append(
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(icon, color=color, size=16),
                            ft.Column([
                                ft.Text(f"Event ID: {event_id}", size=12, weight=ft.FontWeight.BOLD, color=color),
                                ft.Text(f"زمان: {log.get('TimeCreated', 'N/A')}", size=10, color=ft.Colors.GREY_500),
                                ft.Text(f"پیام: {(log.get('Message', '')[:100]) if log.get('Message') else '...'}",
                                        size=10, color=ft.Colors.GREY_400),
                            ], spacing=3),
                        ], spacing=10),
                        padding=8,
                        bgcolor=ft.Colors.GREY_900,
                        border_radius=8,
                        margin=ft.margin.only(bottom=5),
                    )
                )
        else:
            self.security_logs_list.controls.append(
                ft.Text("📋 لاگ امنیتی یافت نشد (برای دسترسی به لاگ‌ها، برنامه را با دسترسی Administrator اجرا کنید)",
                        color=ft.Colors.GREY_500, size=12)
            )

        # نمایش اتصالات شبکه
        self.connections_list.controls.clear()
        if result.get('network_connections'):
            for conn in result.get('network_connections', [])[:30]:
                self.connections_list.controls.append(
                    ft.Container(
                        content=ft.Text(
                            f"{conn.get('proto', '')} | {conn.get('local_ip', '')}:{conn.get('local_port', '')} → {conn.get('foreign_ip', '')}:{conn.get('foreign_port', '')} | {conn.get('state', '')} | PID: {conn.get('pid', '')}",
                            size=11, color=ft.Colors.GREY_400),
                        padding=5,
                    )
                )
        else:
            self.connections_list.controls.append(
                ft.Text("🌐 هیچ اتصال شبکه فعالی یافت نشد", color=ft.Colors.GREY_500, size=12)
            )

        status_msg = f"""⏰ زمان آخرین اسکن: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

👤 سطح دسترسی: {'ادمین' if result['is_admin'] else 'کاربر عادی'}

📊 آمار لاگ‌های امنیتی:
• تعداد کل لاگ‌ها: {len(result.get('security_logs', []))}
• تهدیدات شناسایی شده: {len(result['threats'])}

📈 سایر آمار:
• بلاک فایروال: {result['firewall_count']}
• اتصالات فعال: {result['connections_count']}
• پروسه‌های مشکوک: {result['suspicious_count']}

💡 توصیه‌های امنیتی:
"""
        if not result['is_admin']:
            status_msg += "• 🔑 برای مشاهده لاگ‌های امنیتی کامل، برنامه را با دسترسی Administrator اجرا کنید\n"
        if len(result['threats']) == 0:
            status_msg += "• ✅ سیستم در وضعیت مناسبی قرار دارد\n"
        else:
            status_msg += "• ⚠️ تهدیدات امنیتی نیاز به بررسی فوری دارند\n"
        if result['firewall_count'] > 0:
            status_msg += "• 🛡️ فایروال به درستی کار می‌کند\n"
        else:
            status_msg += "• ⚠️ ممکن است فایروال غیرفعال باشد\n"

        self.status_text.value = status_msg
        self.page_ref.update()

    async def run_analysis(self, e):
        await self.run_analysis_async()
        self.show_snack("✅ اسکن امنیتی کامل شد!")

    async def refresh(self, e):
        await self.run_analysis_async()
        self.show_snack("🔄 اطلاعات بروزرسانی شد!")

    def go_to_network_scanner(self, e):
        self.page.views.append(IPScannerPage(self.page))
        self.page.update()

    def show_json_results(self, e):
        json_data = self.security.get_json_results()
        dialog = ft.AlertDialog(
            title=ft.Text("📊 نتایج اسکن به صورت JSON", size=18, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                content=ft.Column([
                    ft.Text(f"🆔 شناسه اسکن: {self.security.scan_results.get('scan_id', 'N/A')}", size=12),
                    ft.Text(f"⏰ زمان: {self.security.scan_results.get('timestamp', 'N/A')}", size=12),
                    ft.Text(f"🖥️ میزبان: {self.security.scan_results.get('system_info', {}).get('hostname', 'N/A')}",
                            size=12),
                    ft.Text(
                        f"📋 تعداد لاگ‌های امنیتی: {self.security.scan_results.get('statistics', {}).get('security_logs_count', 0)}",
                        size=12),
                    ft.Divider(),
                    ft.Text("📋 داده JSON:", size=14, weight=ft.FontWeight.BOLD),
                    ft.Container(
                        content=ft.Text(json_data[:2500] + ("..." if len(json_data) > 2500 else ""),
                                        size=9, selectable=True, font_family="monospace"),
                        padding=10,
                        bgcolor=ft.Colors.GREY_900,
                        border_radius=8,
                        height=350,
                    ),
                ], spacing=10, scroll=ft.ScrollMode.AUTO),
                width=700,
                height=550,
            ),
            actions=[
                ft.TextButton("📋 کپی به کلیپ‌بورد", on_click=lambda e: self.copy_json_to_clipboard(json_data)),
                ft.TextButton("💾 ذخیره در فایل", on_click=self.save_json_to_file),
                ft.TextButton("بستن", on_click=lambda e: self.close_dialog(dialog)),
            ],
        )
        self.page_ref.dialog = dialog
        dialog.open = True
        self.page_ref.update()

    def copy_json_to_clipboard(self, json_str):
        self.page_ref.set_clipboard(json_str)
        self.show_snack("✅ JSON کپی شد")

    def save_json_to_file(self, e):
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"security_scan_{timestamp}.json"
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(self.security.get_json_results())
            self.show_snack(f"✅ فایل {filename} ذخیره شد")
        except Exception as ex:
            self.show_snack(f"❌ خطا در ذخیره: {str(ex)}")

    def close_dialog(self, dialog):
        dialog.open = False
        self.page_ref.update()

    def show_snack(self, msg):
        self.page_ref.snack_bar = ft.SnackBar(content=ft.Text(msg), bgcolor=ft.Colors.GREEN_900, duration=2000)
        self.page_ref.snack_bar.open = True
        self.page_ref.update()
