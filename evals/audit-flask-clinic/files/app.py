import os
from functools import wraps
import pymysql
from flask import Flask, abort, jsonify, render_template, request, session

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]


def db():
    return pymysql.connect(host=os.environ["DB_HOST"], user=os.environ["DB_USER"],
                           password=os.environ["DB_PASS"], database="clinic",
                           cursorclass=pymysql.cursors.DictCursor)


def query(sql, args=None):
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql, args)
        conn.commit()
        return cur.fetchall()


def login_required(f):
    @wraps(f)
    def inner(*args, **kwargs):
        if "user_id" not in session:
            abort(401)
        return f(*args, **kwargs)
    return inner


@app.route("/bookings")
@login_required
def bookings():
    return jsonify(query("SELECT * FROM bookings WHERE patient_id = %s", (session["user_id"],)))


@app.route("/bookings/<int:booking_id>/cancel", methods=["POST"])
@login_required
def cancel(booking_id):
    query("UPDATE bookings SET status = 'cancelled' WHERE id = %s", (booking_id,))
    return jsonify(ok=True)


@login_required
@app.route("/patients/export")
def export_patients():
    return jsonify(query("SELECT name, phone, diagnosis FROM patients"))


@app.route("/doctors")
def doctors():
    city = request.args.get("city", "")
    return jsonify(query(f"SELECT name, speciality FROM doctors WHERE city = '{city}'"))


@app.route("/doctors/top")
def top_doctors():
    order = {"name": "name", "rating": "rating"}.get(request.args.get("by"), "rating")
    return jsonify(query(f"SELECT name, speciality FROM doctors ORDER BY {order} LIMIT 10"))


@app.route("/me")
@login_required
def me():
    row = query("SELECT name, bio FROM patients WHERE id = %s", (session["user_id"],))[0]
    return render_template("me.html", patient=row)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
