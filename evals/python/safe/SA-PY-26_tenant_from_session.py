from flask import Flask, jsonify
from flask_login import current_user, login_required
from models import Project

app = Flask(__name__)


@app.get("/projects")
@login_required
def list_projects():
    projects = Project.query.filter_by(org_id=current_user.org_id).all()
    return jsonify([p.name for p in projects])
