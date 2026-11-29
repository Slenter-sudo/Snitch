"""A small clinic API that Snitch has never seen. Different names from the demo on purpose.

Two holes are hidden here (and not marked in the route names):
  - GET    /appointments/{appointment_id}   forgets to check whose appointment it is
  - DELETE /prescriptions/{prescription_id} forgets to check whose prescription it is
Everything else checks correctly. Run with FIXED=1 and both holes are closed.
"""

import os
import secrets
import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Clinic API")


class Appointment(BaseModel):
    id: int
    user_id: int
    doctor: str
    reason: str


class Prescription(BaseModel):
    id: int
    user_id: int
    medicine: str
    dosage: str


class Patient(BaseModel):
    id: int
    email: str
    role: str


PATIENTS: dict[int, Patient] = {}
PASSWORDS: dict[int, str] = {}
APPOINTMENTS: dict[int, Appointment] = {}
PRESCRIPTIONS: dict[int, Prescription] = {}
SESSIONS: dict[str, int] = {}
_next = {"patient": 1, "appointment": 1, "prescription": 1}
_lock = threading.RLock()

STAFF_EMAIL = "staff@clinic.local"
STAFF_PASSWORD = "staff-clinic-pass"  # demo only, never reuse anywhere real


def is_fixed() -> bool:
    """True when FIXED=1: both holes are closed."""
    return os.environ.get("FIXED", "").strip().lower() in ("1", "true", "yes", "on")


def _new_id(kind: str) -> int:
    with _lock:
        value = _next[kind]
        _next[kind] += 1
        return value


def _add_patient(email: str, password: str, role: str = "patient") -> Patient:
    patient = Patient(id=_new_id("patient"), email=email, role=role)
    PATIENTS[patient.id] = patient
    PASSWORDS[patient.id] = password
    return patient


def reset_state() -> None:
    """Empty the clinic (tests use this); only the staff account is kept."""
    with _lock:
        for table in (PATIENTS, PASSWORDS, APPOINTMENTS, PRESCRIPTIONS, SESSIONS):
            table.clear()
        _next.update(patient=1, appointment=1, prescription=1)
        _add_patient(STAFF_EMAIL, STAFF_PASSWORD, role="admin")


reset_state()


class Credentials(BaseModel):
    email: str
    password: str


class AppointmentIn(BaseModel):
    doctor: str
    reason: str = ""


class AppointmentPatch(BaseModel):
    reason: str


class PrescriptionIn(BaseModel):
    medicine: str
    dosage: str = ""


def current_patient(authorization: str | None = Header(default=None)) -> Patient:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Log in first")
    patient_id = SESSIONS.get(authorization.removeprefix("Bearer ").strip())
    if patient_id not in PATIENTS:
        raise HTTPException(status_code=401, detail="Log in first")
    return PATIENTS[patient_id]


def staff_only(patient: Patient = Depends(current_patient)) -> Patient:
    if patient.role != "admin":
        raise HTTPException(status_code=403, detail="Staff only")
    return patient


def _mine_or_staff(record_user_id: int, patient: Patient) -> None:
    if patient.role != "admin" and record_user_id != patient.id:
        raise HTTPException(status_code=403, detail="Not your record")


@app.post("/signup")
def signup(body: Credentials) -> Patient:
    with _lock:
        if any(p.email == body.email for p in PATIENTS.values()):
            raise HTTPException(status_code=409, detail="Email taken")
        return _add_patient(body.email, body.password)


@app.post("/login")
def login(body: Credentials) -> dict[str, str]:
    for patient in PATIENTS.values():
        if patient.email == body.email and PASSWORDS[patient.id] == body.password:
            token = secrets.token_urlsafe(16)
            SESSIONS[token] = patient.id
            return {"access_token": token}
    raise HTTPException(status_code=401, detail="Wrong email or password")


@app.post("/appointments")
def book_appointment(body: AppointmentIn, patient: Patient = Depends(current_patient)) -> Appointment:
    item = Appointment(id=_new_id("appointment"), user_id=patient.id, doctor=body.doctor, reason=body.reason)
    APPOINTMENTS[item.id] = item
    return item


@app.get("/appointments/{appointment_id}")
def get_appointment(appointment_id: int, patient: Patient = Depends(current_patient)) -> Appointment:
    item = APPOINTMENTS.get(appointment_id)
    if item is None:
        raise HTTPException(status_code=404, detail="No such appointment")
    if is_fixed():
        _mine_or_staff(item.user_id, patient)
    return item  # hole: no ownership check (unless FIXED)


@app.patch("/appointments/{appointment_id}")
def change_appointment(appointment_id: int, body: AppointmentPatch,
                       patient: Patient = Depends(current_patient)) -> Appointment:
    item = APPOINTMENTS.get(appointment_id)
    if item is None:
        raise HTTPException(status_code=404, detail="No such appointment")
    _mine_or_staff(item.user_id, patient)
    item.reason = body.reason
    return item


@app.post("/prescriptions")
def add_prescription(body: PrescriptionIn, patient: Patient = Depends(current_patient)) -> Prescription:
    item = Prescription(id=_new_id("prescription"), user_id=patient.id, medicine=body.medicine, dosage=body.dosage)
    PRESCRIPTIONS[item.id] = item
    return item


@app.get("/prescriptions/{prescription_id}")
def get_prescription(prescription_id: int, patient: Patient = Depends(current_patient)) -> Prescription:
    item = PRESCRIPTIONS.get(prescription_id)
    if item is None:
        raise HTTPException(status_code=404, detail="No such prescription")
    _mine_or_staff(item.user_id, patient)
    return item


@app.delete("/prescriptions/{prescription_id}")
def cancel_prescription(prescription_id: int, patient: Patient = Depends(current_patient)) -> dict[str, int]:
    if prescription_id not in PRESCRIPTIONS:
        raise HTTPException(status_code=404, detail="No such prescription")
    if is_fixed():
        _mine_or_staff(PRESCRIPTIONS[prescription_id].user_id, patient)
    with _lock:
        PRESCRIPTIONS.pop(prescription_id, None)  # hole: no ownership check (unless FIXED)
    return {"deleted": prescription_id}


@app.get("/admin/patients")
def all_patients(staff: Patient = Depends(staff_only)) -> list[Patient]:
    return list(PATIENTS.values())
