# app.py
from flask import Flask, request, jsonify, render_template
from model import analyze

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    # Accept either JSON (API) or form (browser)
    if request.content_type and 'application/json' in request.content_type:
        data = request.get_json()
        text = data.get("complaint", "")
    else:
        text = request.form.get("complaint", "")

    if not text:
        return jsonify({"error": "No complaint text provided"}), 400

    result = analyze(text)
    # If API caller -> return JSON
    if request.content_type and 'application/json' in request.content_type:
        return jsonify(result)

    # Otherwise render a simple result page for browser
    return render_template('result.html', text=text, category=result["category"], phishing=result["potential_phishing"])

if __name__ == "__main__":
    app.run(debug=True)
