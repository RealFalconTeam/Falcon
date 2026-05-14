import sys
import threading
import flet as ft
import DBMS.db_conector
import app
from Pages.PortScannerPage import PortScannerPage
from Pages.IPscanerPage import IPScannerPage
from Pages.WindowsSecurityCorePage import SecurityDashboardPage

def main(page: ft.Page):
    page.title = "Falcon Security"
    page.theme_mode = ft.ThemeMode.DARK
    page.bgcolor = ft.Colors.BLACK
    page.padding = 0
    page.spacing = 0
    page.scroll = ft.ScrollMode.AUTO

    page.fonts = {
        "vazir": "fonts/Vazir.ttf",
        "vazir-bold": "fonts/Vazir-Bold.ttf"
    }

    setting = DBMS.db_conector.get_setting()

    flask_running = False
    flask_thread = None

    def toggle_api_server(e):
        nonlocal flask_running, flask_thread

        if not flask_running:
            flask_thread = threading.Thread(target=app.run_api, daemon=True)
            flask_thread.start()
            flask_running = True
            api_button.icon_color = ft.Colors.GREEN_ACCENT
            api_button.tooltip = "سرور API فعال است - کلیک برای توقف"
            DBMS.db_conector.update_setting("T")

            page.snack_bar = ft.SnackBar(
                content=ft.Text("✅ سرور API با موفقیت راه‌اندازی شد", font_family="vazir"),
                bgcolor=ft.Colors.GREEN_700,
                duration=2000
            )
            page.snack_bar.open = True
        else:
            flask_running = False
            api_button.icon_color = ft.Colors.RED
            api_button.tooltip = "سرور API غیرفعال است - کلیک برای شروع"
            DBMS.db_conector.update_setting("F")

            page.snack_bar = ft.SnackBar(
                content=ft.Text("⏹️ سرور API متوقف شد", font_family="vazir"),
                bgcolor=ft.Colors.ORANGE_700,
                duration=2000
            )
            page.snack_bar.open = True

        page.update()

    api_button = ft.IconButton(
        icon=ft.Icons.API,
        icon_color=ft.Colors.RED,
        icon_size=20,
        on_click=toggle_api_server,
        tooltip="سرور API غیرفعال است - کلیک برای شروع"
    )

    if setting[3] == "T":
        flask_thread = threading.Thread(target=app.run_api, daemon=True)
        flask_thread.start()
        flask_running = True
        api_button.icon_color = ft.Colors.GREEN_ACCENT
        api_button.tooltip = "سرور API فعال است - کلیک برای توقف"

    def show_about_dialog(e):
        about_dialog = ft.AlertDialog(
            title=ft.Row([
                ft.Image(
                    src="Icon/icon.png",
                    width=100,
                    height=100,
                    fit=ft.ImageFit.CONTAIN,
                ),
                ft.Text("درباره Falcon Security", size=20, weight=ft.FontWeight.BOLD, font_family="vazir"),
            ], spacing=10),
            content=ft.Container(
                width=450,
                padding=20,
                content=ft.Column([
                    ft.Text("🦅 Falcon Security Suite", size=18, weight=ft.FontWeight.BOLD),
                    ft.Text("نسخه 2.0.0", size=12, color=ft.Colors.GREY_400),
                    ft.Divider(),
                    ft.Text("یک مجموعه کامل از ابزارهای امنیت سایبری", font_family="vazir"),
                    ft.Text("• پورت اسکنر پیشرفته", font_family="vazir"),
                    ft.Text("• اسکنر شبکه IP", font_family="vazir"),
                    ft.Text("• آنالیزور لاگ‌های امنیتی ویندوز", font_family="vazir"),
                    ft.Text("• API سرور برای یکپارچگی با سایر سیستم‌ها", font_family="vazir"),
                    ft.Divider(),
                    ft.Text("توسعه یافته توسط: تیم Falcon Security", size=11, color=ft.Colors.GREYE_400, italic=True),
                    ft.Text("© 2024 تمامی حقوق محفوظ است", size=10, color=ft.Colors.GREY_500),
                ], spacing=10),
            ),
            actions=[
                ft.TextButton("بستن", on_click=lambda e: close_dialog(about_dialog)),
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        page.dialog = about_dialog
        about_dialog.open = True
        page.update()

    def close_dialog(dialog):
        dialog.open = False
        page.update()

    def show_help_dialog(e):
        help_dialog = ft.AlertDialog(
            title=ft.Row([
                ft.Icon(ft.Icons.HELP, color=ft.Colors.BLUE_400),
                ft.Text("راهنمای سریع", size=20, weight=ft.FontWeight.BOLD, font_family="vazir"),
            ], spacing=10),
            content=ft.Container(
                width=400,
                padding=20,
                content=ft.Column([
                    ft.Text("📌 پورت اسکنر:", weight=ft.FontWeight.BOLD),
                    ft.Text("اسکن پورت‌های باز یک هدف (IP یا دامنه) در محدوده مشخص", size=12),
                    ft.Text("📌 ایپی اسکنر:", weight=ft.FontWeight.BOLD),
                    ft.Text("شناسایی دستگاه‌های فعال در شبکه محلی", size=12),
                    ft.Text("📌 لاگ انالایزر:", weight=ft.FontWeight.BOLD),
                    ft.Text("تحلیل لاگ‌های امنیتی ویندوز و شناسایی تهدیدات", size=12),
                    ft.Text("📌 سرور API:", weight=ft.FontWeight.BOLD),
                    ft.Text("ارائه قابلیت‌ها از طریق API روی پورت 5555", size=12),
                ], spacing=10),
            ),
            actions=[
                ft.TextButton("بستن", on_click=lambda e: close_dialog(help_dialog)),
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        page.dialog = help_dialog
        help_dialog.open = True
        page.update()

    page.appbar = ft.AppBar(
        title=ft.Row([
            ft.Image(
                src="Icon/cyber-security.png",
                width=35,
                height=35,
            ),            ft.Text("Falcon Security Suite", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
        ], spacing=10),
        bgcolor=ft.Colors.BLUE_800,
        center_title=False,
        toolbar_height=60,
        actions=[
            ft.PopupMenuButton(
                icon=ft.Icons.MORE_VERT,
                items=[
                    ft.PopupMenuItem(
                        content=ft.Row([
                            ft.Icon(ft.Icons.INFO, size=16),
                            ft.Text("درباره ما", font_family="vazir"),
                        ]),
                        on_click=show_about_dialog
                    ),
                    ft.PopupMenuItem(
                        content=ft.Row([
                            ft.Icon(ft.Icons.HELP, size=16),
                            ft.Text("راهنما", font_family="vazir"),
                        ]),
                        on_click=show_help_dialog
                    ),
                ]
            ),
            ft.Container(
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.CENTER,
                    spacing=5,
                    controls=[
                        api_button,
                        ft.Container(
                            content=ft.Row([
                                ft.Icon(ft.Icons.ROUTER, size=12, color=ft.Colors.GREY_400),
                                ft.Text("5555", size=9, color=ft.Colors.GREY_400),
                            ], spacing=3),
                            bgcolor=ft.Colors.BLACK26,
                            border_radius=8,
                            padding=ft.padding.symmetric(horizontal=6, vertical=3),
                        ),
                    ]
                ),
                margin=ft.margin.only(right=10),
            ),
        ],
    )

    def go_to_port_scanner(e):
        page.views.append(PortScannerPage(page))
        page.update()

    def go_to_ip_scanner(e):
        page.views.append(IPScannerPage(page))
        page.update()

    def go_to_win_sec(e):
        page.views.append(SecurityDashboardPage(page))
        page.update()

    tools = [
        {
            "title": "پورت اسکنر",
            "description": "اسکن پورت‌های باز و شناسایی سرویس‌های در حال اجرا",
            "icon": ft.Icons.SECURITY,
            "color": ft.Colors.BLUE_400,
            "on_click": go_to_port_scanner
        },
        {
            "title": "ایپی اسکنر",
            "description": "شناسایی دستگاه‌های متصل به شبکه و بررسی وضعیت آنها",
            "icon": ft.Icons.LAN,
            "color": ft.Colors.GREEN_400,
            "on_click": go_to_ip_scanner
        },
        {
            "title": "لاگ انالایزر",
            "description": "تحلیل لاگ‌های امنیتی ویندوز و شناسایی تهدیدات",
            "icon": ft.Icons.ANALYTICS,
            "color": ft.Colors.ORANGE_400,
            "on_click": go_to_win_sec
        }
    ]

    tool_cards = []
    for tool in tools:
        tool_cards.append(
            ft.Card(
                elevation=5,
                margin=15,
                content=ft.Container(
                    width=280,
                    padding=20,
                    content=ft.Column(
                        alignment=ft.MainAxisAlignment.CENTER,
                        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=15,
                        controls=[
                            ft.Container(
                                width=70,
                                height=70,
                                bgcolor=tool["color"] + "1A",
                                border_radius=35,
                                content=ft.Icon(tool["icon"], size=40, color=tool["color"]),
                            ),
                            ft.Text(tool["title"], size=18, weight=ft.FontWeight.BOLD, font_family="vazir"),
                            ft.Text(tool["description"], size=12, text_align=ft.TextAlign.CENTER,
                                    color=ft.Colors.GREY_400, font_family="vazir"),
                            ft.ElevatedButton(
                                "شروع",
                                icon=ft.Icons.PLAY_ARROW,
                                on_click=tool["on_click"],
                                style=ft.ButtonStyle(
                                    color=ft.Colors.WHITE,
                                    bgcolor=tool["color"],
                                    overlay_color=ft.Colors.TRANSPARENT,
                                ),
                                width=120,
                            ),
                        ],
                    ),
                ),
            )
        )

    stats_section = ft.Container(
        margin=ft.margin.only(top=30, bottom=20),
        content=ft.Row(
            alignment=ft.MainAxisAlignment.CENTER,
            spacing=30,
            wrap=True,
            controls=[
                ft.Container(
                    padding=20,
                    bgcolor=ft.Colors.BLUE_900,
                    border_radius=15,
                    width=200,
                    content=ft.Column(
                        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=10,
                        controls=[
                            ft.Icon(ft.Icons.API, size=30, color=ft.Colors.BLUE_400),
                            ft.Text("API Status", size=12, color=ft.Colors.GREY_400),
                            ft.Text("فعال" if flask_running else "غیرفعال",
                                    size=16, weight=ft.FontWeight.BOLD,
                                    color=ft.Colors.GREEN_400 if flask_running else ft.Colors.RED_400),
                        ]
                    ),
                ),
                ft.Container(
                    padding=20,
                    bgcolor=ft.Colors.GREEN_900,
                    border_radius=15,
                    width=200,
                    content=ft.Column(
                        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=10,
                        controls=[
                            ft.Icon(ft.Icons.SECURITY, size=30, color=ft.Colors.GREEN_400),
                            ft.Text("وضعیت سیستم", size=12, color=ft.Colors.GREY_400),
                            ft.Text("آماده به کار", size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.GREEN_400),
                        ]
                    ),
                ),
                ft.Container(
                    padding=20,
                    bgcolor=ft.Colors.ORANGE_900,
                    border_radius=15,
                    width=200,
                    content=ft.Column(
                        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=10,
                        controls=[
                            ft.Icon(ft.Icons.UPDATE, size=30, color=ft.Colors.ORANGE_400),
                            ft.Text("نسخه", size=12, color=ft.Colors.GREY_400),
                            ft.Text("1.0.0", size=16, weight=ft.FontWeight.BOLD, color=ft.Colors.ORANGE_400),
                        ]
                    ),
                ),
            ]
        ),
    )

    welcome_header = ft.Container(
        margin=ft.margin.only(top=40, bottom=20),
        content=ft.Column(
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=10,
            controls=[
                ft.Image(
                    src="Icon/icon.png",
                    width=75,
                    height=75,
                ),
                ft.Text(" Falcon Security Suite",
                        size=28, weight=ft.FontWeight.BOLD, font_family="vazir"),
                ft.Text("ابزارهای حرفه‌ای امنیت سایبری در یک پلتفرم",
                        size=14, color=ft.Colors.GREY_400, font_family="vazir"),
            ]
        ),
    )

    footer = ft.Container(
        margin=ft.margin.only(top=50),
        padding=20,
        bgcolor=ft.Colors.BLACK12,
        content=ft.Row(
            alignment=ft.MainAxisAlignment.CENTER,
            spacing=20,
            controls=[
                ft.Text("© 2024 Falcon Security Suite", size=10, color=ft.Colors.GREY_500),
                ft.Text("|", size=10, color=ft.Colors.GREY_500),
                ft.Text("تمامی حقوق محفوظ است", size=10, color=ft.Colors.GREY_500, font_family="vazir"),
            ]
        ),
    )

    page.add(
        ft.Column(
            alignment=ft.MainAxisAlignment.CENTER,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=0,
            controls=[
                welcome_header,
                stats_section,
                ft.Container(
                    margin=ft.margin.only(top=40),
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.CENTER,
                        wrap=True,
                        spacing=20,
                        controls=tool_cards,
                    ),
                ),
                footer,
            ]
        )
    )

    def on_view_pop(view):
        page.views.pop()
        top_view = page.views[-1] if page.views else None
        page.update()

    page.on_view_pop = on_view_pop


if __name__ == "__main__":
    ft.run(main, view=ft.AppView.FLET_APP)