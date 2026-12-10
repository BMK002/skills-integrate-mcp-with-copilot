"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import os
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from auth import AuthStore, SESSION_TTL_SECONDS

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}

auth_store = AuthStore()
bootstrap_email = os.environ.get("ACTIVITY_BOOTSTRAP_EMAIL")
bootstrap_password = os.environ.get("ACTIVITY_BOOTSTRAP_PASSWORD")
if bool(bootstrap_email) != bool(bootstrap_password):
    raise RuntimeError(
        "Set both ACTIVITY_BOOTSTRAP_EMAIL and ACTIVITY_BOOTSTRAP_PASSWORD."
    )
if bootstrap_email and bootstrap_password:
    auth_store.bootstrap_owner(bootstrap_email, bootstrap_password, list(activities))


class LoginRequest(BaseModel):
    email: str
    password: str


class RoleAssignmentRequest(BaseModel):
    email: str
    role: Literal["owner", "leader", "moderator"]
    password: str | None = None


def get_current_user(authorization: str | None = Header(default=None)) -> str:
    return auth_store.authenticate(authorization)


def get_activity_or_404(activity_name: str) -> dict:
    activity = activities.get(activity_name)
    if activity is None:
        raise HTTPException(status_code=404, detail="Activity not found")
    return activity


def require_activity_permission(
    activity_name: str, user_email: str, permission: str
) -> None:
    if not auth_store.has_permission(activity_name, user_email, permission):
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to manage this activity.",
        )


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.post("/auth/login")
def login(credentials: LoginRequest):
    token = auth_store.login(credentials.email, credentials.password)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": SESSION_TTL_SECONDS,
    }


@app.get("/auth/me")
def get_current_user_info(current_user: str = Depends(get_current_user)):
    return {
        "email": current_user,
        "activity_roles": auth_store.user_roles(current_user),
    }


@app.post("/auth/logout")
def logout(
    authorization: str | None = Header(default=None),
    current_user: str = Depends(get_current_user),
):
    auth_store.logout(authorization)
    return {"message": f"Signed out {current_user}"}


@app.get("/activities/{activity_name}/roles")
def get_activity_roles(
    activity_name: str, current_user: str = Depends(get_current_user)
):
    get_activity_or_404(activity_name)
    require_activity_permission(activity_name, current_user, "manage_roles")
    return [
        {"email": email, "role": role}
        for email, role in auth_store.activity_roles(activity_name).items()
    ]


@app.post("/activities/{activity_name}/roles", status_code=201)
def assign_activity_role(
    activity_name: str,
    assignment: RoleAssignmentRequest,
    current_user: str = Depends(get_current_user),
):
    get_activity_or_404(activity_name)
    require_activity_permission(activity_name, current_user, "manage_roles")
    try:
        auth_store.assign_role(
            activity_name,
            assignment.email,
            assignment.role,
            assignment.password,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {"email": assignment.email.strip().lower(), "role": assignment.role}


@app.delete("/activities/{activity_name}/roles/{user_email}")
def remove_activity_role(
    activity_name: str,
    user_email: str,
    current_user: str = Depends(get_current_user),
):
    get_activity_or_404(activity_name)
    require_activity_permission(activity_name, current_user, "manage_roles")
    try:
        auth_store.remove_role(activity_name, user_email)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Activity role not found") from error
    return {"message": f"Removed activity role for {user_email}"}


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(activity_name: str, email: str):
    """Sign up a student for an activity"""
    activity = get_activity_or_404(activity_name)

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str,
    email: str,
    current_user: str = Depends(get_current_user),
):
    """Unregister a student from an activity as an assigned manager."""
    activity = get_activity_or_404(activity_name)
    require_activity_permission(activity_name, current_user, "manage_participants")

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
