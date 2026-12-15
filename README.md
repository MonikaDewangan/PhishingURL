# 🛡️ SafeLink – Phishing Website Detection System

### Machine Learning | Cybersecurity | Python | Streamlit

SafeLink is a machine learning-based phishing website detection system designed to identify potentially malicious websites and help users stay safe from online threats.

The application uses a **Random Forest Classifier** to analyze website URL indicators and estimate the possibility of a phishing attack. Users simply enter a URL, and SafeLink generates a phishing risk score, risk level, and prediction through an interactive web interface.

---

## 🚀 Key Features

- **URL-Based Detection:** Analyze websites by simply entering their URL.
- **Automatic Feature Extraction:** Automatically extracts available URL-related indicators without requiring manual feature entry.
- **Machine Learning Model:** Uses a Random Forest Classifier for phishing detection.
- **Risk Percentage:** Displays an estimated phishing risk percentage.
- **Risk Classification:** Categorizes results into LOW, MODERATE, and HIGH risk levels.
- **Security Alert:** Displays a warning popup when a URL receives a high-risk assessment.
- **Cookie Consent:** Includes Accept/Decline cookie preferences.
- **Interactive Dashboard:** Provides a user-friendly interface built with Streamlit.

---

## 🧠 How It Works

SafeLink follows a simple machine learning workflow:

1. **URL Input:** The user enters a website URL.
2. **URL Validation:** The application checks whether the entered URL is valid.
3. **Feature Extraction:** Available URL-based indicators are automatically extracted.
4. **Model Prediction:** Extracted features are passed to the trained Random Forest Classifier.
5. **Risk Assessment:** The model generates phishing and legitimate probability estimates.
6. **Result Display:** The application displays the risk percentage, risk category, prediction, and security alerts.

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Pandas | Data handling and preprocessing |
| Scikit-learn | Machine learning model |
| Random Forest | Classification algorithm |
| Streamlit | Interactive web application |
| Pickle | Model serialization |
| Extra Streamlit Components | Cookie management |

---

## 📊 Dataset Description

The dataset used in this project was obtained from Kaggle.

- **Source:** Kaggle
- **Total Records:** 11,055
- **Total Columns:** 31
- **Predictor Features:** 30 numerical features
- **Target Variable:** Label
- **Missing Values:** 0

🔗 **Dataset Source:** [View Dataset on Kaggle](https://www.kaggle.com/datasets/sai10py/phishing-websites-data/data)

The dataset contains URL and website-related features used to train and evaluate the machine learning classification models.

---

## 📂 Project Structure

```text
SafeLink/
│
├── app.py                  # Streamlit application
├── phishing_model.pkl      # Trained ML model
├── phishing_dataset.csv     # Dataset
├── safelink.ipynb           # Model training notebook
├── requirements.txt         # Project dependencies
└── README.md                # Project documentation
```

---

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/SafeLink.git
```

### 2. Navigate to the Project Directory

```bash
cd SafeLink
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

If you don't have a requirements file, install the packages using:

```bash
pip install streamlit pandas scikit-learn extra-streamlit-components
```

### 4. Run the Application

```bash
streamlit run app.py
```

For Python 3.12 users:

```bash
py -3.12 -m streamlit run app.py
```

### 5. Open the Application

Open the local URL displayed in your terminal, usually:

```text
http://localhost:8501
```

---

## 📊 Model Information

- **Algorithm:** Random Forest Classifier
- **Problem Type:** Binary Classification
- **Input:** Website URL
- **Output:** Phishing or Legitimate prediction
- **Risk Categories:** Low, Moderate, High

The model uses 30 numerical website features in its original training dataset. The application automatically calculates the URL-related indicators and uses neutral values for features that cannot be determined from the URL alone.

---

## 🔮 Future Improvements

- Integration with real-time phishing URL databases.
- Advanced URL and domain reputation analysis.
- Improved feature extraction using website content.
- Integration with WHOIS and DNS-based information.
- Enhanced model accuracy using larger and updated datasets.
- Deployment as a publicly accessible web application.

---

## ⚠️ Limitations

- Some website-level features cannot be extracted from a URL alone.
- The application uses neutral values for unavailable page-level and reputation features.
- Predictions are model estimates and may not always be accurate.
- A low-risk result does not guarantee that a website is safe.
- This project is intended for educational and academic demonstration, not as a production-grade cybersecurity solution.

---

## 👩‍💻 Developed By

**Monika Dewangan**

B.Tech – Computer Science and Engineering

Interested in Artificial Intelligence, Machine Learning, and Data Science.

---

### ⭐ Support

If you find this project interesting, consider giving this repository a star!

**Stay alert. Stay safe. Stay protected with SafeLink. 🛡️**
