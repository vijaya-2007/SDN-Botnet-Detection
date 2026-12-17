import random
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, send_file, jsonify
)
import pandas as pd
from pathlib import Path
from io import BytesIO
from detector import BotnetDetector
from werkzeug.utils import secure_filename
from database import (
    init_db, log_prediction, recent_predictions,
    all_predictions, chart_data, verify_user, total_count
)
from pdf_export import generate_single_pdf, generate_all_pdf

app = Flask(__name__)
app.secret_key = "sdn-guard-secret-key-2024"

BASE_DIR   = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

detector = BotnetDetector(BASE_DIR)


# ── Startup ────────────────────────────────────────────────────────────────
@app.before_request
def startup():
    if not getattr(app, "_ready", False):
        init_db()
        detector.ensure_models()
        app._ready = True


# ── Home / Dashboard ───────────────────────────────────────────────────────
@app.route("/")
def index():
    label_counts, hour_counts = chart_data()

    all_labels  = ["Normal", "Botnet", "DDoS", "Scan"]
    pie_labels  = all_labels
    pie_data    = [label_counts.get(l, 0) for l in all_labels]

    bar_labels  = list(hour_counts.keys())
    bar_data    = list(hour_counts.values())

    return render_template(
        "index.html",
        stats   = detector.stats(),
        recent  = recent_predictions(8),
        total   = total_count(),
        pie_labels = pie_labels,
        pie_data   = pie_data,
        bar_labels = bar_labels,
        bar_data   = bar_data,
    )


# ── Single Prediction ──────────────────────────────────────────────────────
@app.route("/predict", methods=["GET", "POST"])
def predict():
    result = None
    if request.method == "POST":
        try:
            row = {
                "duration":  float(request.form["duration"]),
                "protocol":  request.form["protocol"],
                "src_bytes": float(request.form["src_bytes"]),
                "dst_bytes": float(request.form["dst_bytes"]),
                "packets":   float(request.form["packets"]),
                "syn_count": float(request.form["syn_count"]),
                "dst_port":  int(request.form["dst_port"]),
                "unique_dst":float(request.form["unique_dst"]),
                "flow_rate": float(request.form["flow_rate"]),
            }
            result = detector.predict_one(row)
            log_prediction(result, row)
            session["last_result"] = result
        except Exception as exc:
            flash(f"Prediction failed: {exc}", "error")
    return render_template("predict.html", result=result)


# ── CSV Batch Upload ───────────────────────────────────────────────────────
@app.route("/upload", methods=["GET", "POST"])
def upload():
    report = None
    if request.method == "POST":
        file = request.files.get("dataset")
        if not file or not file.filename:
            flash("Choose a CSV file first.", "error")
        elif not file.filename.lower().endswith(".csv"):
            flash("Only CSV files are supported.", "error")
        else:
            name = secure_filename(file.filename)
            path = UPLOAD_DIR / name
            file.save(path)
            try:
                df     = pd.read_csv(path)
                report = detector.predict_dataframe(df)
                # log first 100 rows to DB
                for r in report["results"][:100]:
                    log_prediction(r)
            except Exception as exc:
                flash(f"Could not process CSV: {exc}", "error")
    return render_template("upload.html", report=report)


# ── Login ──────────────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if verify_user(username, password):
            session["logged_in"] = True
            session["username"]  = username
            flash(f"Welcome back, {username}!", "success")
            return redirect(url_for("index"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


# ── Logout ─────────────────────────────────────────────────────────────────
@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("index"))


# ── History ────────────────────────────────────────────────────────────────
@app.route("/history")
def history():
    predictions = all_predictions(500)
    return render_template("history.html", predictions=predictions)


# ── Live Simulation API ────────────────────────────────────────────────────
@app.route("/simulate")
def simulate():
    return render_template("simulate.html")


@app.route("/api/simulate")
def api_simulate():
    """Return one randomly generated prediction as JSON."""
    protocols = ["TCP", "UDP", "ICMP"]
    attack_type = random.choices(
        ["normal", "botnet", "ddos", "scan"],
        weights=[55, 15, 20, 10]
    )[0]

    if attack_type == "normal":
        row = {
            "duration":   round(random.uniform(0.1, 30), 2),
            "protocol":   random.choice(protocols),
            "src_bytes":  round(random.uniform(100, 12000), 1),
            "dst_bytes":  round(random.uniform(100, 15000), 1),
            "packets":    random.randint(1, 80),
            "syn_count":  random.randint(0, 8),
            "dst_port":   random.choice([80, 443, 53, 22]),
            "unique_dst": random.randint(1, 5),
            "flow_rate":  round(random.uniform(0.1, 25), 2),
        }
    elif attack_type == "botnet":
        row = {
            "duration":   round(random.uniform(1, 90), 2),
            "protocol":   random.choice(protocols),
            "src_bytes":  round(random.uniform(1000, 80000), 1),
            "dst_bytes":  round(random.uniform(100, 5000), 1),
            "packets":    random.randint(20, 500),
            "syn_count":  random.randint(5, 70),
            "dst_port":   random.choice([4444, 6667, 8080, 443]),
            "unique_dst": random.randint(2, 18),
            "flow_rate":  round(random.uniform(15, 150), 2),
        }
    elif attack_type == "ddos":
        row = {
            "duration":   round(random.uniform(0.01, 3), 2),
            "protocol":   random.choice(protocols),
            "src_bytes":  round(random.uniform(100, 10000), 1),
            "dst_bytes":  round(random.uniform(1000, 100000), 1),
            "packets":    random.randint(200, 5000),
            "syn_count":  random.randint(80, 1200),
            "dst_port":   random.choice([80, 443, 53]),
            "unique_dst": random.randint(10, 200),
            "flow_rate":  round(random.uniform(100, 1500), 2),
        }
    else:  # scan
        row = {
            "duration":   round(random.uniform(0.01, 5), 2),
            "protocol":   random.choice(protocols),
            "src_bytes":  round(random.uniform(100, 3000), 1),
            "dst_bytes":  round(random.uniform(100, 5000), 1),
            "packets":    random.randint(1, 40),
            "syn_count":  random.randint(0, 15),
            "dst_port":   random.randint(1, 65535),
            "unique_dst": random.randint(15, 150),
            "flow_rate":  round(random.uniform(5, 100), 2),
        }

    result = detector.predict_one(row)
    result["protocol"] = row["protocol"]
    log_prediction(result, row)
    return jsonify(result)


# ── PDF Export ─────────────────────────────────────────────────────────────
@app.route("/export/pdf/all")
def export_pdf_all():
    if not session.get("logged_in"):
        flash("Please login to export PDF reports.", "error")
        return redirect(url_for("login"))
    preds = all_predictions(500)
    pdf_bytes = generate_all_pdf(preds)
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="sdn_detection_history.pdf"
    )


@app.route("/export/pdf/last")
def export_pdf_last():
    result = session.get("last_result")
    if not result:
        flash("No recent prediction found. Make a prediction first.", "error")
        return redirect(url_for("predict"))
    pdf_bytes = generate_single_pdf(result)
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="sdn_prediction_report.pdf"
    )


# ── About ──────────────────────────────────────────────────────────────────
@app.route("/xai")
def xai():
    result = session.get("last_result")
    return render_template("xai.html", result=result)


@app.route("/drift")
def drift():
    stats = detector.concept_drift_stats()
    zd    = detector.zero_day_stats()
    return render_template("drift.html", stats=stats, zd=zd)


@app.route("/about")
def about():
    return render_template("about.html")


# ── Run ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    detector.ensure_models()
    app._ready = True
    app.run(debug=True)
