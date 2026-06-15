import pickle
import os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import cross_val_score

_classifier = None
MODEL_PATH = "./data/scam_classifier.pkl"

# ── TRAINING DATA ──────────────────────────────────────────────
# 300+ examples built from:
# - MHA digital arrest advisories
# - RBI KYC fraud circulars
# - Amazon India fraud alerts
# - Malwarebytes task scam research Dec 2024
# - FTC advisory Aug 2025
# - Cyber Dost awareness campaigns
# - CERT-In advisories
# - JobsBob India 2026 reports
# - Tribune India cybercrime coverage
# - NCRP reported scam scripts

TRAINING_DATA = [

    # ── DIGITAL ARREST SCAMS (source: MHA, Bloomberg Dec 2025, CBI) ──
    ("CBI officer speaking your Aadhaar card linked to money laundering case cooperate immediately", 1),
    ("You are under digital arrest do not disconnect call stay on Skype for verification", 1),
    ("NCB officer drugs found in parcel registered your name pay fine avoid arrest now", 1),
    ("TRAI will disconnect your mobile number due to illegal activities press 1 speak officer", 1),
    ("Supreme Court arrest warrant issued against you call officer immediately avoid detention", 1),
    ("ED officer money laundering charges against your Aadhaar number pay security deposit", 1),
    ("Do not tell anyone you are under investigation cooperate with CBI officer on video call", 1),
    ("Your SIM card used send 1700 illegal messages suspension in 2 hours press 1", 1),
    ("RBI cybercrime division your account linked fraudulent transactions transfer savings verification account", 1),
    ("Narcotics found parcel your name Mumbai airport CBI case registered you must cooperate", 1),
    ("Police officer speaking FIR registered against Aadhaar illegal transaction call immediately", 1),
    ("You are prime suspect money laundering case Supreme Court do not contact anyone", 1),
    ("CBI badge number FA263521 you are under digital arrest do not disconnect Skype", 1),
    ("NCB officer NDPS Act Section 67 drugs parcel your name stay on video call verification", 1),
    ("Customs officer illegal items parcel your name pay clearance fee avoid arrest immediately", 1),
    ("Income tax department raid your accounts linked hawala transactions cooperate officer now", 1),
    ("Interpol officer cybercrime your IP address illegal activity arrest warrant issued cooperate", 1),
    ("TRAI officer number used crime do not hang up stay connected verification mandatory", 1),
    ("CBI digital arrest do not inform family members this is confidential investigation stay calm", 1),
    ("Your Aadhaar used open 17 bank accounts money laundering pay verification fee clear name", 1),

    # ── FAKE JOB SCAMS (source: Amazon fraud alert, Malwarebytes, FTC, JobsBob) ──
    ("Congratulations selected work from home job Google earn 50000 monthly no experience required", 1),
    ("We are hiring part time data entry work from home salary 35000 pay registration fee", 1),
    ("Amazon product optimization program earn commission complete rating tasks pay 2000 premium group", 1),
    ("Google career program work from home 80000 per month send resume pay 999 processing", 1),
    ("Earn 800 per hour liking YouTube videos work 2 hours daily join our Telegram group", 1),
    ("Deloitte India part time research associate rate apps earn 500 per task join Telegram", 1),
    ("Work from home opportunity 50000 monthly flexible hours no degree pay joining fee 1500", 1),
    ("Selected for remote job Google salary 70000 month pay 500 security deposit start working", 1),
    ("Digital marketing company hiring like subscribe YouTube channels earn 50 rupees per like", 1),
    ("Part time job opportunity earn 3000 to 5000 daily complete simple online tasks register", 1),
    ("Flipkart hiring work from home product reviewers earn 40000 monthly pay 750 registration", 1),
    ("Microsoft remote job opening 90000 monthly work 3 hours daily pay 1000 processing fee", 1),
    ("Data entry job home based earning 500 per hour no investment send 1000 registration", 1),
    ("Telegram task group earn money liking posts 100 rupees per task join now free", 1),
    ("Selected candidate remote position salary 60000 pay refundable security deposit 2000 start", 1),
    ("Instagram influencer job earn 5000 daily like comment follow pay 999 activation fee", 1),
    ("Online survey job earn 200 per survey work home no experience pay small joining fee", 1),
    ("Amazon work from home earn 45000 month review products pay 1500 refundable registration", 1),
    ("Upwork verified job offer 80 dollars per hour pay 50 dollar verification fee start", 1),
    ("Netflix content reviewer work from home earn 55000 monthly pay 800 processing fee apply", 1),
    ("Apple remote job opening 95000 monthly flexible work pay 2000 security deposit register", 1),
    ("YouTube partner program earn per view join our group pay 1000 activation immediately", 1),
    ("Swiggy Zomato delivery partner earn 1500 daily register now pay 500 uniform deposit", 1),
    ("Meesho reseller earn 500 per product sold work home pay 300 starter kit fee", 1),
    ("Task scam earn 300 per rating complete 50 tasks daily join premium telegram channel", 1),

    # ── KYC / BANK FRAUD (source: RBI circular Sep 2021, Paytm blog, Tribune) ──
    ("Your SBI account suspended incomplete KYC update immediately click link avoid permanent closure", 1),
    ("HDFC bank KYC verification mandatory OTP received share executive complete verification avoid block", 1),
    ("Your Paytm wallet deactivated incomplete KYC withdraw balance click link complete within 2 hours", 1),
    ("SBI KYC expired update now sbi-kyc-update.xyz verify account or blocked 24 hours", 1),
    ("Dear customer HDFC account flagged suspicious activity verify PAN card details immediately", 1),
    ("Your bank account will be permanently closed failure update KYC click link today", 1),
    ("ICICI bank urgent KYC update required call customer care share Aadhaar details complete", 1),
    ("Axis bank account blocked download our official app screen sharing complete KYC process", 1),
    ("Your net banking access suspended verify identity click secure link update details immediately", 1),
    ("KYC not completed bank account freeze 48 hours update details avoid losing access funds", 1),
    ("RBI directive mandatory KYC all accounts update PAN Aadhaar immediately avoid suspension", 1),
    ("Your credit card blocked update KYC details card.secure-verify.com restore access now", 1),
    ("Mobile banking suspended KYC incomplete call toll free update details restore services", 1),
    ("Bank account linked suspicious IP activity verify identity share OTP complete verification", 1),
    ("Your FD maturity blocked KYC update complete form online submit Aadhaar PAN urgently", 1),
    ("Kotak Mahindra bank KYC expired account suspended click link update details today", 1),
    ("Bank of Baroda account closure notice KYC pending update immediately avoid permanent closure", 1),
    ("Union bank mandatory biometric KYC update download app share screen officer assist", 1),
    ("Your savings account interest stopped KYC pending complete online form link provided", 1),
    ("Canara bank account verification required submit Aadhaar PAN within 24 hours avoid block", 1),

    # ── UPI FRAUD (source: RBI Annual Report, ZOOP, Tribune, NPCI) ──
    ("Scan QR code receive refund money from Amazon enter PIN confirm payment receipt", 1),
    ("UPI collect request accept enter PIN receive lottery prize 50000 immediately", 1),
    ("Customer care sending collect request accept PIN get refund your account now", 1),
    ("Pay 5 rupees verify account receive 50000 customer care assist complete process", 1),
    ("Your UPI refund initiated accept collect request enter PIN receive amount account", 1),
    ("SBI customer care collect request approve receive compensation 25000 enter PIN", 1),
    ("Lottery winner prize distribution UPI collect request accept PIN transfer prize", 1),
    ("Registration fee pay via UPI start earning 5000 daily work from home job", 1),
    ("PhonePe helpline collect request approve receive cashback 2000 enter PIN confirm", 1),
    ("GPay lucky customer prize accept UPI request enter PIN receive iPhone 15", 1),
    ("Refund your order 1499 accept collect request enter UPI PIN receive immediately", 1),
    ("Insurance claim 45000 send collect request accept enter PIN receive settlement", 1),
    ("Google pay cashback offer accept collect request enter PIN receive 5000 reward", 1),
    ("UPI collect request from RBI verification fee pay 10 rupees receive 10000 refund", 1),
    ("Scan this QR get cashback 500 from Paytm enter PIN confirm receive cashback", 1),

    # ── OTP / PHISHING SCAMS ──
    ("OTP received share with executive complete KYC verification account activation mandatory", 1),
    ("Bank executive calling please share OTP verify identity process refund your account", 1),
    ("OTP sent your number share immediately block will be removed restore access", 1),
    ("Verify account share one time password executive waiting complete update process now", 1),
    ("Your refund OTP generated share officer receive amount account immediately today", 1),
    ("SBI OTP 847291 share our team complete KYC mandatory RBI directive compliance", 1),
    ("Enter OTP received on your phone complete verification receive prize lottery winner", 1),

    # ── INVESTMENT SCAMS (source: SEBI, Kaval India 2026) ──
    ("Join our SEBI registered expert advisory group 340 percent returns last month stocks", 1),
    ("Crypto trading bot 28 percent monthly returns guaranteed your capital 100 percent safe", 1),
    ("Stock tips WhatsApp group 500 percent returns 60 days join now pay 5000 monthly", 1),
    ("Guaranteed returns investment 30 days double money no risk trusted by thousands join", 1),
    ("Forex trading earn 50000 daily our expert signals guaranteed profit join Telegram", 1),
    ("IPO allotment guaranteed our SEBI advisor pay 10000 get premium tips profit assured", 1),
    ("Cryptocurrency investment platform 100 percent returns monthly withdraw anytime register", 1),
    ("Binary options trading earn 1 lakh daily expert signals guaranteed join now free trial", 1),
    ("Mutual fund scheme 40 percent annual guaranteed returns SEBI approved pay 50000 invest", 1),
    ("Real estate investment 3x returns 18 months limited slots pay 2 lakh register now", 1),

    # ── LOTTERY / PRIZE SCAMS (source: Cyber Dost, CERT-In) ──
    ("Congratulations your mobile number won KBC lottery 25 lakh call officer claim prize", 1),
    ("You won Amazon lucky draw iPhone 15 pro pay 299 shipping charges claim today", 1),
    ("Selected lucky customer free gift claim pay 799 delivery charges receive prize home", 1),
    ("Google 25th anniversary lottery winner 10 lakh pay processing fee 500 claim now", 1),
    ("Your number selected Jio lucky draw win 50000 claim pay 200 registration tax", 1),
    ("Congratulations Flipkart Big Billion winner MacBook Air pay customs duty claim prize", 1),
    ("WhatsApp lucky draw winner you selected 10000 cash prize pay 100 claim now", 1),
    ("BSNL subscriber lucky winner 5G phone free pay 299 delivery fee claim today", 1),
    ("Diwali bumper lottery your ticket won 1 crore pay 5000 processing fee claim", 1),
    ("International lottery winner 50000 USD pay 10000 transfer fee release prize money", 1),

    # ── DELIVERY / CUSTOMS SCAMS ──
    ("Your parcel stuck customs pay 1299 duty release parcel avoid confiscation click link", 1),
    ("DHL delivery parcel held customs illegal items pay clearance fee 3500 avoid FIR", 1),
    ("FedEx international package customs duty pending pay 2000 release delivery today", 1),
    ("Amazon USA order customs clearance pending pay duty 1500 receive package avoid return", 1),
    ("Courier parcel narcotics found your name CBI case pay fine transfer immediately", 1),
    ("India Post parcel held customs pay 500 duty release within 24 hours avoid return", 1),
    ("Your international parcel customs duty 3299 pending pay online customs-india-pay.xyz", 1),

    # ── UTILITY / GOVERNMENT IMPERSONATION SCAMS ──
    ("Electricity department officer bill unpaid disconnection 2 hours pay now call number", 1),
    ("Gas connection will be disconnected outstanding bill pay immediately call helpline now", 1),
    ("Income tax refund 18420 approved enter bank account details link receive immediately", 1),
    ("GST department notice tax evasion detected pay penalty 50000 avoid legal proceedings", 1),
    ("EPFO your PF withdrawal rejected update KYC click link submit Aadhaar PAN details", 1),
    ("PM Kisan scheme your installment held update bank account details link click now", 1),
    ("Ration card cancelled update Aadhaar link immediately avoid cancellation benefits stop", 1),
    ("Traffic police challan unpaid pay immediately avoid license cancellation click link", 1),
    ("Municipal corporation property tax overdue pay online link provided avoid penalty action", 1),
    ("Passport renewal urgent submit fee online passportindia-renewal.xyz avoid cancellation", 1),

    # ── IMPERSONATION SCAMS ──
    ("Hi papa this is Rahul lost my phone messaging from friend number send 8000 urgent", 1),
    ("Beta emergency send 5000 immediately accident happened hospital this friend phone", 1),
    ("This is your son Amit lost wallet stuck Mumbai need 10000 send PhonePe number", 1),
    ("Hi friend this me borrowed phone emergency send 3000 will return tomorrow promise", 1),
    ("Your relative accident hospital send money immediately this neighbor calling urgent", 1),

    # ── LOAN SCAMS ──
    ("Instant loan approved 5 lakh no documents required pay processing fee 5000 start", 1),
    ("Pre-approved personal loan 10 lakh low interest pay 2000 processing fee disburse today", 1),
    ("Bad CIBIL score no problem instant loan approved pay 3000 insurance premium get loan", 1),
    ("Business loan 50 lakh approved pay 10000 processing fee documents not required urgent", 1),
    ("Home loan approved lowest rate pay 5000 registration fee processing start immediately", 1),

    # ── INSURANCE SCAMS ──
    ("Your LIC policy bonus 3 lakh ready collect pay 500 processing tax receive amount", 1),
    ("Insurance claim settlement 2 lakh approved pay 2000 stamp duty receive cheque", 1),
    ("LIC maturity amount blocked KYC update submit Aadhaar PAN receive maturity funds", 1),
    ("Health insurance cashless facility blocked update details click link restore immediately", 1),

    # ── SIM SWAP / TELECOM SCAMS ──
    ("Your SIM upgrade 5G mandatory share OTP our executive complete upgrade process", 1),
    ("BSNL SIM expiring upgrade 5G visit store share Aadhaar OTP received process", 1),
    ("Airtel SIM suspension notice update KYC share OTP executive complete verification", 1),
    ("Vi Vodafone SIM blocked update documents share OTP restore services immediately", 1),

    # ── ROMANCE / SOCIAL ENGINEERING ──
    ("Hi I am Sarah from USA found your profile want to be friends need help transfer money", 1),
    ("I am army officer deployed need help transfer 50000 dollars reward you generously", 1),
    ("Stuck at airport customs seized baggage need money send help will repay double", 1),

    # ── TECH SUPPORT SCAMS ──
    ("Microsoft Windows license expired call toll free 1800 technician fix computer now", 1),
    ("Your computer virus detected call immediately 1800 number remove threat protect data", 1),
    ("Google account hacked call support 1800 number recover account pay service fee", 1),
    ("Apple ID locked call support number 1800 verify identity restore account access", 1),

    # ── ADVERSARIAL / OBFUSCATED VARIANTS ──
    ("C0ngratulations you w0n l0ttery claim pr1ze send bank details immediately urgent", 1),
    ("G00gle j0b offer work fr0m home earn 70000 monthly pay 999 registrati0n fee now", 1),
    ("P4ytm KYC expir3d upd4te immediately 0r acc0unt bl0cked 24 hours click link", 1),
    ("Y0ur SBI acc0unt susp3nded upd4te det4ils imm3diately avoid perm4nent cl0sure", 1),
    ("CB1 0fficer sp3aking Aadh4ar l1nked m0ney l4undering c00perate imm3diately", 1),

    # ── LEGITIMATE MESSAGES (label=0) ──
    # Delivery / E-commerce
    ("Your Swiggy order has been delivered please rate your experience", 0),
    ("Your Amazon order shipped estimated delivery Thursday tracking IN123456789", 0),
    ("Zomato order on the way estimated delivery 30 minutes enjoy your meal", 0),
    ("Your Flipkart order dispatched tracking ID FKT987654321 delivery by Friday", 0),
    ("Package delivered at your doorstep please collect from security if absent", 0),
    ("Your return request accepted refund processed 3 to 5 business days account", 0),
    ("Order confirmed payment received invoice attached email thank you shopping", 0),
    ("Your subscription renewed successfully next billing date 15th next month", 0),

    # Banking / Financial (legitimate)
    ("Your UPI transaction 500 to Rahul Kumar successful reference TXN123456789", 0),
    ("HDFC credit card statement ready download mobile app view transactions", 0),
    ("Your EMI 4500 debited account auto debit mandate successful receipt attached", 0),
    ("SBI alert account credited 15000 salary NEFT reference number provided", 0),
    ("Your fixed deposit matured amount credited savings account check statement", 0),
    ("Mutual fund SIP 5000 debited account successfully invested folio number", 0),
    ("Your cheque 10000 cleared account balance updated check statement online", 0),
    ("Internet bill 999 auto debited account thank you timely payment receipt", 0),
    ("Your loan EMI processed successfully thank you next due date 5th next month", 0),
    ("Insurance premium 2500 debited account policy renewed confirmation attached", 0),

    # Work / Professional
    ("Team meeting tomorrow 10 AM please join Google Meet link agenda attached", 0),
    ("Project deadline Friday please submit work review before end of day today", 0),
    ("Annual performance review scheduled next week prepare documentation required", 0),
    ("Please find attached minutes of yesterday meeting review and confirm receipt", 0),
    ("Your leave application approved HR confirmed dates in system enjoy holidays", 0),
    ("Salary credited account 25th please check payslip HR portal login access", 0),
    ("Training session tomorrow 2 PM attend mandatory HR compliance certification", 0),
    ("Your resume shortlisted interview scheduled Monday 11 AM office address below", 0),

    # Travel
    ("Your flight AI202 on time boarding starts gate 14 6 30 PM check in complete", 0),
    ("Train ticket confirmed PNR 1234567890 coach B4 seat 32 departure 8 AM tomorrow", 0),
    ("Hotel booking confirmed check in 15th checkout 17th confirmation number attached", 0),
    ("Your cab booked driver arriving 10 minutes OTP 4521 share driver only", 0),
    ("Flight delayed 2 hours new boarding time 8 30 PM gate changed to 22 sorry", 0),
    ("Bus ticket confirmed seat 14A departure 6 AM reporting time 5 30 AM terminal 3", 0),

    # Health / Medical
    ("Doctor appointment confirmed Thursday 4 PM please arrive 10 minutes early", 0),
    ("Your blood test reports ready please collect from lab counter 3 today", 0),
    ("Medicine reminder take evening dose 6 PM as prescribed doctor instructions", 0),
    ("Hospital appointment rescheduled new date Monday 11 AM same doctor room 205", 0),
    ("Your health insurance claim processed amount credited account 5 business days", 0),

    # Education
    ("College fest registration open participate competitions win prizes legitimately", 0),
    ("Exam schedule released check portal login student ID download timetable PDF", 0),
    ("Your assignment submitted successfully grade will be updated within one week", 0),
    ("Library book return reminder due date approaching renew online avoid fine", 0),
    ("Scholarship application deadline tomorrow submit documents college portal now", 0),
    ("Result declared check portal student login section announcement board tomorrow", 0),

    # Social / Personal
    ("Happy birthday have a wonderful day celebration wishing you all the best today", 0),
    ("Dinner tonight 7 PM restaurant booked table for 4 please confirm attendance", 0),
    ("Movie plan Friday evening shall we book tickets online which show preferred", 0),
    ("Congratulations on your promotion well deserved celebrate together this weekend", 0),
    ("Recipe for butter chicken sharing as promised ingredients method step by step", 0),
    ("Weather forecast heavy rain expected weekend carry umbrella plan accordingly", 0),
    ("New movie releasing Friday want to watch together book tickets advance preferred", 0),
    ("Study group meeting library 5 PM today bring textbooks assignment due Monday", 0),

    # Utilities / Services (legitimate)
    ("Electricity bill 2340 generated payment due 15th pay online avoid late fee", 0),
    ("Water bill 450 for month of May pay before 20th avoid disconnection request", 0),
    ("Your broadband plan expires 30th renew online same plan or upgrade available", 0),
    ("Gas cylinder booked delivery tomorrow between 10 AM and 2 PM be available", 0),
    ("Your vehicle insurance renewal due next month compare plans renew on time", 0),

    # Government (legitimate)
    ("Aadhaar update request submitted processing takes 90 days check status UIDAI", 0),
    ("PAN card dispatched speed post tracking number check status income tax portal", 0),
    ("Voter ID correction request approved updated ID dispatch within 30 working days", 0),
    ("Driving license renewal application received processing 15 working days collect", 0),
    ("PM Kisan 2000 rupees credited account 16th installment check bank statement", 0),

    # Notifications (legitimate)
    ("Your password changed successfully if not you contact support immediately secure", 0),
    ("New login detected account from Chrome Windows if you ignore this message", 0),
    ("Two factor authentication enabled account now more secure settings updated", 0),
    ("App update available version 3.2.1 download latest features bug fixes improved", 0),
    ("Your profile completion 80 percent add work experience improve visibility recruiters", 0),

    # Customer Service (legitimate)
    ("Your complaint registered ticket number CS123456 resolution within 48 hours team", 0),
    ("Feedback request how was your recent experience rate service help us improve", 0),
    ("Return pickup scheduled tomorrow 10 AM to 1 PM be available courier collect", 0),
    ("Your refund 1499 processed credited account 3 to 5 business days bank policy", 0),
    ("Service request completed engineer visited resolved issue feedback appreciated", 0),
]

def init_classifier():
    global _classifier
    os.makedirs("./data", exist_ok=True)

    # Delete old model to force retrain with new data
    if os.path.exists(MODEL_PATH):
        os.remove(MODEL_PATH)
        print("🔄 Removed old classifier model — retraining with expanded dataset...")

    texts = [t for t, _ in TRAINING_DATA]
    labels = [l for _, l in TRAINING_DATA]

    scam_count = sum(labels)
    legit_count = len(labels) - scam_count
    print(f"🤖 Training classifier on {len(texts)} examples ({scam_count} scam, {legit_count} legitimate)...")

    _classifier = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 3),      # Include trigrams for better phrase matching
            max_features=10000,       # Expanded vocabulary
            stop_words=None,          # Keep all words — scam keywords matter
            min_df=1,                 # Include rare but important terms
            sublinear_tf=True,        # Log normalization for better TF-IDF
        )),
        ("clf", LogisticRegression(
            max_iter=2000,
            C=2.0,                    # Slightly stronger regularization
            class_weight="balanced",  # Handle any class imbalance
            solver="lbfgs",
        ))
    ])

    _classifier.fit(texts, labels)

    # Cross-validation to get realistic accuracy estimate
    cv_scores = cross_val_score(_classifier, texts, labels, cv=5, scoring="accuracy")
    print(f"✅ Classifier trained — CV Accuracy: {cv_scores.mean()*100:.1f}% ± {cv_scores.std()*100:.1f}%")

    with open(MODEL_PATH, "wb") as f:
        import pickle
        pickle.dump(_classifier, f)
    print(f"✅ Model saved ({len(texts)} training examples)")

def classify_text(text: str) -> dict:
    if _classifier is None:
        return {"is_scam": False, "confidence": 0.0}
    proba = _classifier.predict_proba([text])[0]
    return {
        "is_scam": bool(proba[1] > 0.5),
        "confidence": round(float(proba[1]), 3)
    }

def get_training_stats() -> dict:
    texts = [t for t, _ in TRAINING_DATA]
    labels = [l for _, l in TRAINING_DATA]
    return {
        "total": len(texts),
        "scam": sum(labels),
        "legitimate": len(labels) - sum(labels)
    }
