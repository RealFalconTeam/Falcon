import flet as ft
import socket
import threading
from datetime import datetime
from collections import Counter
import time
import traceback

import DBMS.db_conector


def PortScannerPage(page: ft.Page):
    page.fonts = {
        "vazir": "../../fonts/Vazir.ttf"
    }

    page.scroll = ft.ScrollMode.AUTO
    page.padding = 20
    page.bgcolor = ft.Colors.TRANSPARENT

    current_port_text = ft.Text("", style=ft.TextStyle(color=ft.Colors.YELLOW, font_family="vazir", size=11))
    progress_bar = ft.ProgressBar(width=350, visible=False, bar_height=6)
    progress_text = ft.Text("", size=11)
    is_scanning = False
    scan_thread = None
    should_stop = False

    found_ports = []
    found_ports_lock = threading.Lock()

    KNOWN_SERVICES = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 81: "HTTP-Alt", 110: "POP3", 111: "RPC", 135: "RPC",
        139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
        995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
        5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
        27017: "MongoDB",
    }

    summary_card = ft.Card(
        elevation=3,
        margin=ft.margin.only(bottom=15),
        visible=False,
        content=ft.Container(padding=15, content=ft.Column(spacing=10))
    )

    ports_list = ft.Column(spacing=8, scroll=ft.ScrollMode.AUTO, height=250)

    ports_container = ft.Container(
        content=ports_list,
        padding=10,
        bgcolor=ft.Colors.BLACK12,
        border_radius=12,
        visible=False,
    )

    advanced_info = ft.Container(
        visible=False,
        border_radius=8,
        bgcolor=ft.Colors.BLACK38,
        padding=12,
        margin=ft.margin.only(top=10),
    )

    db_status_text = ft.Text("", size=11, color=ft.Colors.GREY_400)

    def get_service_name(port):
        return KNOWN_SERVICES.get(port, "Unknown")

    def show_port_details(port, e):
        service = get_service_name(port)

        detail_dialog = ft.AlertDialog(
            title=ft.Row([
                ft.Icon(ft.Icons.INFO_OUTLINE, color=ft.Colors.BLUE_400),
                ft.Text(f"جزئیات پورت {port}", size=18, weight=ft.FontWeight.BOLD),
            ], spacing=10),
            content=ft.Container(
                width=350,
                padding=20,
                content=ft.Column([
                    ft.Text(f"🔹 شماره پورت: {port}", size=14),
                    ft.Text(f"🔹 سرویس پیش‌فرض: {service}", size=14),
                    ft.Text(f"🔹 پروتکل: TCP", size=14),
                    ft.Text(f"🔹 وضعیت: باز", size=14, color=ft.Colors.GREEN_400),
                    ft.Text(
                        f"🔹 خطرپذیری: {'بالا' if port in [21, 23, 445, 3389] else 'متوسط' if port in [80, 443, 3306] else 'کم'}",
                        size=14, color=ft.Colors.ORANGE_400),
                    ft.Text(f"🔹 توصیه: {get_recommendation(port)}", size=12, color=ft.Colors.BLUE_400),
                ], spacing=12),
            ),
            actions=[
                ft.TextButton("بستن", on_click=lambda e: close_dialog(detail_dialog)),
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )

        page.dialog = detail_dialog
        detail_dialog.open = True
        page.update()

    def get_recommendation(port):
        recommendations = {
            21: "از FTP امن (SFTP) استفاده کنید",
            22: "از کلید SSH استفاده کنید، رمز عبور ضعیف نگذارید",
            23: "Telnet ناامن است، از SSH استفاده کنید",
            80: "از HTTPS به جای HTTP استفاده کنید",
            3306: "MySQL را از اینترنت در دسترس نگذارید",
            3389: "از VPN و احراز هویت قوی استفاده کنید",
            445: "SMB را با احتیاط باز کنید، خطر باج‌افزار",
        }
        return recommendations.get(port, "پورت را بررسی و محدود کنید")

    def close_dialog(dialog):
        dialog.open = False
        page.update()

    def save_to_database(target, ports_str, result_text):
        print(f"🔵 [دیتابیس] شروع ذخیره‌سازی: target={target}, ports={ports_str}, result={result_text}")

        try:
            def show_saving():
                db_status_text.value = f"💾 در حال ذخیره‌سازی در دیتابیس... (هدف: {target})"
                db_status_text.color = ft.Colors.BLUE_400
                db_status_text.visible = True
                page.update()

            page.run_thread(show_saving)

            if not hasattr(DBMS.db_conector, 'add_port_open'):
                error_msg = "تابع add_port_open در db_conector وجود ندارد!"
                print(f"❌ {error_msg}")
                print(f"📋 توابع موجود: {dir(DBMS.db_conector)}")
                raise Exception(error_msg)

            print("✅ تابع add_port_open پیدا شد، در حال فراخوانی...")

            result = DBMS.db_conector.add_port_open(target, ports_str, result_text)
            print(f"📝 نتیجه تابع دیتابیس: {result}")

            def show_success():
                db_status_text.value = f"✅ ذخیره‌سازی با موفقیت انجام شد! (پورت‌ها: {ports_str})"
                db_status_text.color = ft.Colors.GREEN_400
                page.update()

                def hide_message():
                    time.sleep(4)
                    db_status_text.visible = False
                    page.update()

                threading.Thread(target=hide_message, daemon=True).start()

            page.run_thread(show_success)
            print(f"✅ اطلاعات در دیتابیس ذخیره شد: هدف={target}, پورت‌ها={ports_str}")
            return True

        except Exception as e:
            error_details = traceback.format_exc()
            print(f"❌ خطا در دیتابیس: {e}")
            print(f"📋 جزئیات کامل خطا:\n{error_details}")

            def show_error():
                db_status_text.value = f"❌ خطا در دیتابیس: {str(e)[:60]}"
                db_status_text.color = ft.Colors.RED_400
                db_status_text.visible = True
                page.update()

                def hide_message():
                    time.sleep(6)
                    db_status_text.visible = False
                    page.update()

                threading.Thread(target=hide_message, daemon=True).start()

            page.run_thread(show_error)
            return False

    def add_port_to_table(port):
        service = get_service_name(port)

        port_card = ft.Card(
            elevation=2,
            content=ft.Container(
                content=ft.Row([
                    ft.Container(
                        width=80,
                        content=ft.Text(str(port), size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.BLUE_400),
                    ),
                    ft.Container(
                        width=80,
                        content=ft.Row([
                            ft.Icon(ft.Icons.CHECK_CIRCLE, size=18, color=ft.Colors.GREEN_400),
                            ft.Text("باز", size=13, color=ft.Colors.GREEN_400, weight=ft.FontWeight.BOLD),
                        ], spacing=5),
                    ),
                    ft.Container(
                        width=120,
                        content=ft.Row([
                            ft.Icon(ft.Icons.WEB_STORIES, size=18, color=ft.Colors.ORANGE_400),
                            ft.Text(service, size=13, color=ft.Colors.WHITE70),
                        ], spacing=5),
                    ),
                    ft.IconButton(
                        icon=ft.Icons.INFO_OUTLINE,
                        icon_size=18,
                        tooltip="جزئیات بیشتر",
                        on_click=lambda e, p=port: show_port_details(p, e),
                    ),
                ], spacing=15, alignment=ft.MainAxisAlignment.START),
                padding=12,
            )
        )

        ports_list.controls.append(port_card)
        ports_list.controls.sort(key=lambda x: int(x.content.content.controls[0].content.value))
        ports_container.visible = True
        page.update()

    def scan_port(target, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((target, port))
            sock.close()
            return result == 0
        except socket.gaierror:
            return False
        except Exception as e:
            print(f"خطا در اسکن پورت {port}: {e}")
            return False

    def perform_scan(target, start_port, end_port):
        nonlocal found_ports, should_stop

        print(f"🔵 شروع اسکن: target={target}, start={start_port}, end={end_port}")

        with found_ports_lock:
            found_ports.clear()

        total_ports = end_port - start_port + 1
        open_ports = []
        scan_start_time = datetime.now()

        def update_ui_start():
            summary_card.visible = True
            ports_list.controls.clear()
            ports_container.visible = False
            advanced_info.visible = False
            db_status_text.visible = False
            current_port_text.color = ft.Colors.YELLOW

            summary_card.content.content.controls.clear()
            summary_card.content.content.controls.append(
                ft.Row([ft.Icon(ft.Icons.ANALYTICS, size=20, color=ft.Colors.BLUE_400),
                        ft.Text("خلاصه اسکن", size=16, weight=ft.FontWeight.BOLD)])
            )
            summary_card.content.content.controls.append(ft.Divider(height=1))
            summary_card.content.content.controls.append(
                ft.Column([
                    ft.Text(f"🎯 هدف: {target}", size=13),
                    ft.Text(f"📊 محدوده: {start_port} - {end_port}", size=13),
                    ft.Text(f"📈 تعداد پورت‌ها: {total_ports}", size=13),
                    ft.Text(f"⏰ زمان شروع: {scan_start_time.strftime('%H:%M:%S')}", size=11, color=ft.Colors.GREY_400),
                ], spacing=5)
            )
            page.update()

        page.run_thread(update_ui_start)

        for i, port in enumerate(range(start_port, end_port + 1)):
            if should_stop:  # بررسی توقف
                print("🛑 اسکن توسط کاربر متوقف شد")
                break

            progress = (i + 1) / total_ports

            def update_progress():
                progress_bar.value = progress
                progress_text.value = f"{int(progress * 100)}%"
                current_port_text.value = f"🔍 در حال اسکن پورت: {port}"
                page.update()

            page.run_thread(update_progress)

            is_open = scan_port(target, port)

            if is_open:
                open_ports.append(port)
                print(f"✅ پورت باز واقعی یافت شد: {port}")

                with found_ports_lock:
                    found_ports.append(port)

                def add_port(p=port):
                    existing_ports = []
                    for c in ports_list.controls:
                        try:
                            existing_ports.append(int(c.content.content.controls[0].content.value))
                        except:
                            pass

                    if p not in existing_ports:
                        add_port_to_table(p)
                        current_port_text.value = f"✅ پورت باز یافت شد: {p}"
                        current_port_text.color = ft.Colors.GREEN_400
                        page.update()

                page.run_thread(add_port)

            time.sleep(0.005)

        scan_end_time = datetime.now()
        scan_duration = (scan_end_time - scan_start_time).total_seconds()

        sorted_open_ports = sorted(open_ports)
        original_target = target_field.value.strip()

        def update_final():
            nonlocal should_stop

            summary_card.content.content.controls.append(
                ft.Column([
                    ft.Divider(),
                    ft.Row([ft.Icon(ft.Icons.CHECK_CIRCLE, size=16, color=ft.Colors.GREEN_400),
                            ft.Text(f"پورت‌های باز: {len(sorted_open_ports)}", size=13,
                                    weight=ft.FontWeight.BOLD)]),
                    ft.Row([ft.Icon(ft.Icons.TIMER, size=16, color=ft.Colors.BLUE_400),
                            ft.Text(f"زمان اسکن: {scan_duration:.2f} ثانیه", size=12)]),
                    ft.Row([ft.Icon(ft.Icons.LIST_ALT, size=16, color=ft.Colors.ORANGE_400),
                            ft.Text(
                                f"پورت‌های یافت شده: {', '.join(map(str, sorted_open_ports)) if sorted_open_ports else 'هیچکدام'}",
                                size=11)]),
                ], spacing=8)
            )

            print(f"🔵 [مهم] در حال ذخیره‌سازی در دیتابیس برای هدف: {original_target}")
            print(f"🔵 پورت‌های باز: {sorted_open_ports}")

            if sorted_open_ports:
                current_port_text.value = f"✨ اسکن کامل شد! {len(sorted_open_ports)} پورت باز یافت شد"
                current_port_text.color = ft.Colors.GREEN_400

                ports_grid = ft.GridView(
                    expand=1,
                    runs_count=5,
                    max_extent=100,
                    child_aspect_ratio=1.0,
                    spacing=8,
                    run_spacing=8,
                )

                for port in sorted_open_ports:
                    ports_grid.controls.append(
                        ft.Container(
                            content=ft.Text(str(port), size=14, weight=ft.FontWeight.BOLD),
                            bgcolor=ft.Colors.BLUE_900,
                            border_radius=8,
                            padding=10,
                            on_click=lambda e, p=port: show_port_details(p, e)
                        )
                    )

                services = [get_service_name(p) for p in sorted_open_ports]
                most_common = Counter(services).most_common(1)[0][0] if services else "ندارد"

                stats_content = ft.Column([
                    ft.Text("📊 آمار پیشرفته", size=14, weight=ft.FontWeight.BOLD),
                    ft.Divider(),
                    ft.Text(f"• میانگین زمان هر پورت: {scan_duration / total_ports:.3f} ثانیه", size=11),
                    ft.Text(f"• تراکم پورت‌های باز: {(len(sorted_open_ports) / total_ports) * 100:.1f}%", size=11),
                    ft.Text(f"• پرتکرارترین سرویس: {most_common}", size=11),
                    ft.Text(f"• لیست کامل: {', '.join(map(str, sorted_open_ports))}", size=11,
                            color=ft.Colors.GREEN_400),
                ], spacing=6)

                advanced_info.content = ft.Column([
                    stats_content,
                    ft.Divider(),
                    ft.Text("🔢 نمایش گرید پورت‌ها:", size=12, weight=ft.FontWeight.BOLD),
                    ft.Container(height=200, content=ports_grid),
                ], spacing=10)
                advanced_info.visible = True

                ports_str = ','.join(map(str, sorted_open_ports))
                print(f"🔵 در حال ذخیره پورت‌های باز: {ports_str}")
                save_to_database(original_target, ports_str, "OPEN PORT")

            else:
                current_port_text.value = "🔒 اسکن کامل شد! هیچ پورت بازی یافت نشد"
                current_port_text.color = ft.Colors.ORANGE_400

                print(f"🔵 در حال ذخیره عدم وجود پورت باز")
                save_to_database(original_target, "0", "NOT OPEN PORT")

            # غیرفعال کردن حالت اسکن
            progress_bar.visible = False
            progress_text.visible = False
            target_field.disabled = False
            start_port_field.disabled = False
            end_port_field.disabled = False
            scan_button.text = "شروع اسکن جدید"
            scan_button.icon = ft.Icons.PLAY_ARROW
            scan_button.disabled = False
            page.update()

        page.run_thread(update_final)


        should_stop = False

    def start_scan_thread(e):
        nonlocal is_scanning, scan_thread, should_stop

        if is_scanning:
            should_stop = True
            is_scanning = False
            if scan_thread and scan_thread.is_alive():
                scan_thread.join(timeout=2)

            current_port_text.value = "⏹️ اسکن متوقف شد"
            current_port_text.color = ft.Colors.ORANGE
            scan_button.text = "شروع اسکن"
            scan_button.icon = ft.Icons.PLAY_ARROW
            scan_button.disabled = False
            target_field.disabled = False
            start_port_field.disabled = False
            end_port_field.disabled = False
            progress_bar.visible = False
            progress_text.visible = False
            page.update()
            return

        target = target_field.value.strip()
        if not target:
            current_port_text.value = "❌ لطفا آدرس معتبر وارد کنید"
            current_port_text.color = ft.Colors.RED
            page.update()
            return

        original_target = target
        try:
            if not target.replace('.', '').isdigit():
                target = socket.gethostbyname(target)
                current_port_text.value = f"🔍 آدرس IP: {target}"
                page.update()
        except socket.gaierror:
            current_port_text.value = "❌ آدرس یا دامنه نامعتبر است"
            current_port_text.color = ft.Colors.RED
            page.update()
            return

        try:
            start_port = int(start_port_field.value)
            end_port = int(end_port_field.value)
            if start_port < 1 or end_port > 65535 or start_port > end_port:
                current_port_text.value = "❌ محدوده پورت نامعتبر (1 تا 65535)"
                current_port_text.color = ft.Colors.RED
                page.update()
                return
        except ValueError:
            current_port_text.value = "❌ مقدار پورت نامعتبر است"
            current_port_text.color = ft.Colors.RED
            page.update()
            return

        is_scanning = True
        should_stop = False
        scan_button.text = "توقف اسکن"
        scan_button.icon = ft.Icons.STOP
        target_field.disabled = True
        start_port_field.disabled = True
        end_port_field.disabled = True
        progress_bar.visible = True
        progress_text.visible = True
        progress_bar.value = 0
        current_port_text.value = "در حال آماده‌سازی..."
        current_port_text.color = ft.Colors.YELLOW
        summary_card.visible = False
        ports_container.visible = False
        advanced_info.visible = False
        db_status_text.visible = False
        page.update()

        scan_thread = threading.Thread(
            target=perform_scan,
            args=(target, start_port, end_port),
            daemon=True
        )
        scan_thread.start()

    def go_back(e):
        nonlocal is_scanning, should_stop
        is_scanning = False
        should_stop = True
        page.views.pop()
        page.update()

    target_field = ft.TextField(
        hint_text="مثال: 127.0.0.1 یا google.com",
        width=280,
        text_size=13,
        dense=True,
        content_padding=10,
        value="127.0.0.1"
    )

    start_port_field = ft.TextField(
        hint_text="شروع",
        width=100,
        value="1",
        text_size=13,
        dense=True,
        content_padding=8
    )

    end_port_field = ft.TextField(
        hint_text="پایان",
        width=100,
        value="100",
        text_size=13,
        dense=True,
        content_padding=8
    )

    scan_button = ft.ElevatedButton(
        "شروع اسکن",
        on_click=start_scan_thread,
        icon=ft.Icons.PLAY_ARROW,
        width=160,
        height=45,
        style=ft.ButtonStyle(
            color=ft.Colors.WHITE,
            bgcolor=ft.Colors.BLUE_700,
        )
    )

    scrollable_content = ft.Column(
        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
        spacing=20,
        scroll=ft.ScrollMode.AUTO,
        controls=[
            ft.Icon(ft.Icons.SECURITY, size=50, color=ft.Colors.BLUE_400),
            ft.Text("پورت اسکنر پیشرفته", size=24, weight=ft.FontWeight.BOLD),
            ft.Divider(height=5, color=ft.Colors.TRANSPARENT),

            ft.Card(
                elevation=3,
                content=ft.Container(
                    padding=20,
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.CENTER,
                        wrap=True,
                        controls=[
                            target_field,
                            ft.Text("پورت‌ها:", size=13, weight=ft.FontWeight.BOLD),
                            start_port_field,
                            ft.Text("-", size=13),
                            end_port_field,
                            scan_button,
                        ],
                        spacing=12
                    )
                )
            ),

            ft.Container(
                content=ft.Column([
                    current_port_text,
                    ft.Row([progress_bar, progress_text], alignment=ft.MainAxisAlignment.CENTER, spacing=10),
                    db_status_text,
                ], spacing=5, horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                padding=8,
                bgcolor=ft.Colors.TRANSPARENT,
                border_radius=8,
                width=500,
            ),

            ft.Container(
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.LIST_ALT, size=20, color=ft.Colors.BLUE_400),
                        ft.Text("نتایج اسکن", size=20, weight=ft.FontWeight.BOLD),
                    ], spacing=10),
                    ft.Divider(),
                    summary_card,
                    ports_container,
                    advanced_info,
                ], spacing=15),
                padding=20,
                bgcolor=ft.Colors.BLACK12,
                border_radius=15,
                width=550,
            )
        ]
    )

    return ft.View(
        route="/port_scanner",
        controls=[
            ft.AppBar(
                title=ft.Text("Port Scanner", size=18, weight=ft.FontWeight.BOLD),
                bgcolor=ft.Colors.BLUE_800,
                leading=ft.IconButton(ft.Icons.ARROW_BACK, on_click=go_back),
                toolbar_height=50,
            ),
            ft.Container(
                content=scrollable_content,
                padding=20,
                expand=True,
            )
        ],
        vertical_alignment=ft.MainAxisAlignment.START,
        spacing=0,
        padding=0
    )