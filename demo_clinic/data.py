import csv
import os
import random
import shutil
import sqlite3

from werkzeug.security import generate_password_hash

BASE = os.environ.get("CLINIC_DATA", "/tmp/clinic")
DATABASE = os.path.join(BASE, "clinic.db")
LEAFLETS = os.path.join(BASE, "leaflets")
PATIENTS = 500
ACCOUNTS = 50

DOCTORS = [("Dr Niamh Walsh", "General Practice"), ("Dr Tomasz Zielinski", "General Practice"), ("Dr Priya Nair", "Paediatrics"), ("Dr Conor Daly", "Cardiology"), ("Dr Lucia Ferreira", "Dermatology")]
FIRST = ["Aoife", "Liam", "Grace", "Oisin", "Emma", "Noah", "Zoe", "Jakub", "Amy", "Daniel", "Ava", "Pedro", "Chloe"]
LAST = ["Murphy", "Kelly", "O'Connor", "Byrne", "Smith", "Kowalski", "Silva", "Brown", "Davis", "Doyle", "Wilson"]
NOTES = ["Type 2 diabets", "Asthma", "High blood pressure", "Depression", "Pregnant, 20 weeks", "Epilepsy", "Migraine"]
FILES = {
    "flu.txt": "Flu: rest, drink water, and keep children at home until they feel better.",
    "asthma.txt": "Asthma: always carry your blue inhaler. Children's inhalers need a spacer",
    "opening-hours.txt": "Monday to Friday, 08:30 to 17:30. Close on bank holidays.",
}


def connect():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def make_patients():
    rng = random.Random(1)
    codes = rng.sample(range(0x100000, 0xFFFFFF), PATIENTS)
    patients = []
    for number, code in enumerate(codes, start=1):
        name = "Sean O'Brien" if number == 1 else f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        born = f"{rng.randint(1940, 2020)}-{rng.randint(1, 12):02}-{rng.randint(1, 28):02d}"
        notes = f"{rng.choice(NOTES)} (REC-{code:06X})"
        patients.append((number, f"P{number:04d}", name, born, f"patient{number}@example.com", notes))
    return patients

def reset():
    shutil.rmtree(BASE, ignore_errors=True)
    for folder in (LEAFLETS, os.path.join(BASE, "backup")):
        os.makedirs(folder)

    patients = make_patients()
    with connect() as db:
        db.executescript("""
            CREATE TABLE doctors (id INTEGER PRIMARY KEY, name TEXT, specialty TEXT);
            CREATE TABLE patients (id INTEGER PRIMARY KEY, number TEXT, name TEXT, born TEXT, email TEXT, notes TEXT);
            CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT, role TEXT, patient_id INTEGER);
            CREATE TABLE appointments (id INTEGER PRIMARY KEY, reference TEXT, patient_id INTEGER, doctor_id INTEGER,
                                       day TEXT, time TEXT, reason TEXT, UNIQUE (doctor_id, day, time));
            CREATE TABLE messages (id INTEGER PRIMARY KEY, patient_id INTEGER, text TEXT);
        """)
        db.executemany("INSERT INTO doctors (name, specialty) VALUES (?, ?)", DOCTORS)
        db.executemany("INSERT INTO patients VALUES (?, ?, ?, ?, ?, ?)", patients)
        users = [(f"p{n:04d}", f"pass-p{n:04d}", "patient", n) for n in range(1, ACCOUNTS + 1)]
        users.append(("reception", "reception-pass", "staff", None))
        db.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [(u, generate_password_hash(p, "pbkdf2:sha256:1000"), r, i) for u, p, r, i in users])
        db.executemany("INSERT INTO appointments VALUES (1, 'A-00001', 1, 1, '2027-02-01', '09:00', 'Check-up')")

    for name, text in FILES.items():
        with open(os.path.join(LEAFLETS, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    with open(os.path.join(BASE, "backup", "patients.csv"), "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(patients)