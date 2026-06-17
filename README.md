[README.md](https://github.com/user-attachments/files/27311827/README.md)

# SUSLINK

SusLink  is a AI-powered phishing detection system that automatically scans incoming emails and assigns a risk score with clear reasoning.


## Features

- 📩 Automatic Email Scanning :
Detects phishing emails instantly when a new email arrives
- ⚠️ Risk Score System :
Assigns a score to each email to indicate how dangerous it is
- 🤖 AI-Based Detection :
Uses machine learning models to analyze email patterns and behavior
- ✍️ Manual Email Analysis :
Users can paste any email content to check if it is phishing
- 📊 Dashboard & History :
View previously scanned emails and their results
- 🔐 User-Friendly Interface :
Simple and clean UI for easy interaction


## Installation

## 🔧 Setup Instructions

1. Clone the repository:

   ```bash
   git clone <suslink-repo-link>
   ```

2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

3. Create a `.env` file:

   * Copy `src/.env.example`
   * Rename it to `.env`
   * Fill in your credentials:

   ```env
   EMAIL_USER=your_email@gmail.com
   EMAIL_PASS=your_app_password
   ```

4. How to get Gmail App Password:

   * Enable 2-Step Verification in your Google account
   * Go to App Passwords
   * Generate a password for "Mail"

5. Run the app:

   ```bash
   python suslink/app/app.py
   ```

6. Open browser:

   ```
   http://127.0.0.1:5000/
   ```

## Demo    

 https://github.com/user-attachments/assets/f747b7be-24c5-43b0-a86a-a7248f4906bf
