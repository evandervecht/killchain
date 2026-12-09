from flask import Flask, request, jsonify
from models import Project

app = Flask(__name__)


@app.get("/projects")
def list_projects():
    org_id = request.args.get("org_id")
    projects = Project.query.filter_by(org_id=org_id).all()
    return jsonify([p.name for p in projects])
