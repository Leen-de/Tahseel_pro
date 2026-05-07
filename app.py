from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
import hashlib
import re
from cryptography.fernet import Fernet # المكتبة الجديدة للتشفير

app = Flask(__name__)
app.secret_key = "leen_secure_key"

# إعداد مفتاح التشفير (هذا هو السيمترك إنكربشن)
key = Fernet.generate_key()
cipher_suite = Fernet(key)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///tahseel_final.db'
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fullname = db.Column(db.String(100))
    username = db.Column(db.String(50), unique=True)
    password = db.Column(db.String(256))
    role = db.Column(db.String(20))
    secret_note = db.Column(db.LargeBinary) # ملاحظة مشفرة

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

@app.route('/')
def index(): return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        fullname, username, password, role = request.form['fullname'], request.form['username'], request.form['password'], request.form['role']
        if len(password) < 6 or not re.search(r"\d", password):
            flash("Weak password!")
            return redirect(url_for('register'))
        hashed_pw = hash_password(password)
        try:
            new_user = User(fullname=fullname, username=username, password=hashed_pw, role=role)
            db.session.add(new_user)
            db.session.commit()
            return redirect(url_for('index'))
        except: flash("User exists!")
    return render_template('register.html')

@app.route('/login', methods=['POST'])
def login():
    username, password = request.form['username'], hash_password(request.form['password'])
    user = User.query.filter_by(username=username, password=password).first()
    if user:
        session['user_id'] = user.id
        if user.role == 'admin': return render_template('admin_dashboard.html', user=user.username)
        
        # فك تشفير الملاحظة إذا كانت موجودة لعرضها للطالب
        note = ""
        if user.secret_note:
            note = cipher_suite.decrypt(user.secret_note).decode()
        return render_template('student_dashboard.html', user=user.username, note=note)
    flash("Error!")
    return redirect(url_for('index'))

@app.route('/save_note', methods=['POST'])
def save_note():
    user = User.query.get(session['user_id'])
    note_text = request.form['note']
    # تشفير الملاحظة قبل حفظها (Symmetric Encryption AES)
    user.secret_note = cipher_suite.encrypt(note_text.encode())
    db.session.commit()
    flash("Note Saved Securely!")
    return redirect(url_for('index'))

if __name__ == '__main__':
    with app.app_context(): db.create_all()
    app.run(debug=True)