import mysql.connector
import json

db = mysql.connector.connect(
    host="localhost",
    user="root",
    passwd="",
    database="falcon_db",
)

def add_port_open(ip , ports , dis):
    if (db.is_connected()):
        cursor = db.cursor()
        cursor.execute(f"INSERT INTO open_port (ip , ports ,dis) VALUES ('{ip}' , '{ports}' ,'{dis}')")
        db.commit()
        print('ok')

def add_ip_open(scan_results):
    if (db.is_connected()):
        cursor = db.cursor()

        scan_time = scan_results.get('scan_time', '')
        network_range = scan_results.get('network_range', '')
        total_ips_scanned = scan_results.get('total_ips_scanned', 0)
        device_count = scan_results.get('device_count', 0)

        active_devices_json = json.dumps(scan_results.get('active_devices', []), ensure_ascii=False)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INT AUTO_INCREMENT PRIMARY KEY,
                scan_time VARCHAR(50),
                network_range VARCHAR(50),
                total_ips_scanned INT,
                device_count INT,
                active_devices TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            INSERT INTO scan_history 
            (scan_time, network_range, total_ips_scanned, device_count, active_devices) 
            VALUES (%s, %s, %s, %s, %s)
        """, (scan_time, network_range, total_ips_scanned, device_count, active_devices_json))

        db.commit()
        return True
    return False

def get_ip_history():
    if (db.is_connected()):
        cursor = db.cursor()
        cursor.execute(f"SELECT ip FROM ip_history")
        return cursor.fetchall()

def get_latest_scan():
    """دریافت آخرین اسکن انجام شده"""
    if (db.is_connected()):
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT * FROM scan_history 
            ORDER BY created_at DESC 
            LIMIT 1
        """)
        result = cursor.fetchone()

        # تبدیل active_devices از JSON به لیست
        if result and result.get('active_devices'):
            try:
                if isinstance(result['active_devices'], str):
                    result['active_devices'] = json.loads(result['active_devices'])
            except:
                result['active_devices'] = []

        return result
    return None

def get_scan_by_id(scan_id):
    if (db.is_connected()):
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT * FROM scan_history WHERE id = %s", (scan_id,))
        return cursor.fetchone()
    return None

def get_port_open():
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM open_port")
    result = cursor.fetchall()
    return result

def login(username , password):
    if (db.is_connected()):
        cursor = db.cursor()
        cursor.execute(f"SELECT * FROM login WHERE username = '{username}' AND pass = '{password}'")
        result = cursor.fetchone()
        return result

def register( my ,username, password):
    if (db.is_connected()):
        cursora = db.cursor()
        cursora.execute(f"select * from login where username = '{my}'")
        result = cursora.fetchone()
        if (result[4] == "ADMIN"):
            cs = db.cursor()
            cs.execute(f"select * from login where username = '{username}'")
            resulta = cs.fetchone()
            if (resulta == None):
                cursor = db.cursor()
                cursor.execute("INSERT INTO login (username, pass) VALUES (%s, %s)", (username, password))
                db.commit()
                return True
            else:
                return False
        else:
            return False
    else:
        return False

def winsec(data):
    if not db.is_connected():
        print("Database not connected")
        return False

    try:
        cursor = db.cursor()

        if isinstance(data, str):
            json_data = json.loads(data)
        else:
            json_data = data

        # استخراج فیلدها از JSON
        scan_id = json_data.get('scan_id')
        scan_time = json_data.get('timestamp')
        hostname = json_data.get('system_info', {}).get('hostname')
        total_threats = json_data.get('statistics', {}).get('total_threats', 0)
        security_logs_count = json_data.get('statistics', {}).get('security_logs_count', 0)

        # اصلاح کوئری با استفاده از parameterized query (امن و بدون مشکل SQL injection)
        sql = """
            INSERT INTO winsec (scan_id, scan_time, hostname, data, total_threats, security_logs_count) 
            VALUES (%s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
            data = VALUES(data),
            scan_time = VALUES(scan_time),
            total_threats = VALUES(total_threats),
            security_logs_count = VALUES(security_logs_count)
        """

        # اجرای کوئری با پارامترها
        cursor.execute(sql, (scan_id, scan_time, hostname, data, total_threats, security_logs_count))
        db.commit()

        print(f"✅ Data saved successfully! Scan ID: {scan_id}")
        return True

    except json.JSONDecodeError as e:
        print(f"❌ JSON Decode Error: {e}")
        return False
    except Exception as e:
        print(f"❌ Database Error: {e}")
        db.rollback()
        return False

def winsec_get():
    if(db.is_connected()):
        cursor = db.cursor()
        cursor.execute("""
            SELECT *
            FROM winsec 
            ORDER BY scan_time DESC 
            LIMIT 1
        """)
        results = cursor.fetchall()
        return results

def get_setting():
    if (db.is_connected()):
        cursor = db.cursor()
        cursor.execute("SELECT * FROM settings WHERE id = 1")
        result = cursor.fetchone()
        return result

def update_setting(res):
    if (db.is_connected()):
        cursor = db.cursor()
        cursor.execute(f"UPDATE settings SET data = '{res}' WHERE id = 1")
        db.commit()

def db_close():
    db.close()
