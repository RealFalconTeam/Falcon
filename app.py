from flask import *
import os

import DBMS.db_conector
app = Flask(__name__)
app.secret_key = os.urandom(24)

@app.route("/")
def index():
    if session.get('login_st'):
        return redirect('/doshbord')
    return render_template("index.html")
@app.route('/login', methods=['POST'])
def login():
    email = str(request.form.get("email"))
    passw = str(request.form.get("pass"))

    loginst = DBMS.db_conector.login(email , passw)

    print(loginst)

    if loginst == None :
        return redirect('/')
    else:
        if (loginst[3] == "ok"):
            session['login_st'] = True
            session['user'] = email
            return redirect("/doshbord")
        else:
            return "رمز عبور یا ایمیل اشتباه است"
@app.route("/register")
def register():
    if session.get('login_st'):
        return render_template('register.html')
    else:
        return redirect('/')
@app.route('/register_complete', methods=['POST'])
def register_complete():
    if session.get('login_st'):
        email = str(request.form.get("email"))
        passw = str(request.form.get("pass"))
        if(email == "" or passw == ""):
            return redirect('/register')
        loginst = DBMS.db_conector.register(session.get("user") , email , passw)
        if loginst:
            return redirect('/doshbord')
        else:
            return "خطا"
    else:
        return redirect('/')
@app.route("/doshbord")
def doshbord():
    if not session.get('login_st'):
        return redirect("/")
    return render_template('doshbord.html' , user = session.get('user'))
@app.route("/open_port")
def open_port():
    if not session.get('login_st'):
        return redirect("/")
    else:
        rea = DBMS.db_conector.get_port_open()
        return render_template('open_port.html', res=rea)
@app.route("/ip_history")
def open_ip():
    if not session.get('login_st'):
        return redirect("/")
    else:
        rea = DBMS.db_conector.get_latest_scan()
        return render_template('ip_history.html', res=rea)
@app.route("/win_sec")
def win_sec():
    if not session.get('login_st'):
        return redirect("/")
    else:
        rea = DBMS.db_conector.winsec_get()
        return render_template('win_sec.html', res=rea)
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

def run_api():
    import sys
    if 'flask' not in sys.modules or not hasattr(app, '_started'):
        app.run(debug=False, port=5555, use_reloader=False , host='0.0.0.0')
        app._started = True
