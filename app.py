# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import timedelta, datetime


try:
    import firebase_admin
    from firebase_admin import credentials, firestore
except Exception as e:
    # Provide a clearer runtime hint if firebase_admin isn't available. This
    # helps users who accidentally run the system Python instead of the
    # project's virtualenv python.
    print("ERROR: failed to import firebase_admin.\n\n"
          "Hint: run the app with the project's virtualenv Python, for example:\n"
          "  C:\\path\\to\\project\\venv\\Scripts\\python.exe app.py\n\n"
          "Or install the dependency into the active environment:\n"
          "  pip install firebase-admin\n\n"
          f"Original error: {e}")
    raise
import logging

app = Flask(__name__)
# Palitan ito ng mas secure na secret key para sa production
app.secret_key = "replace_this_with_a_random_secret_key"
app.permanent_session_lifetime = timedelta(minutes=30)

# Dummy user database (hashed passwords)
users = {
    "admin@baylaguna.gov.ph": generate_password_hash("1234"),
    "user": generate_password_hash("abcd")
}

cred = credentials.Certificate('flaskloginapp-fce92-firebase-adminsdk-fbsvc-898f32f6bf.json')
firebase_admin.initialize_app(cred)
db = firestore.client()

# Basic logging for debugging (in production configure a proper logger)
logging.basicConfig(level=logging.INFO)

@app.route("/", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("settings"))

    if request.method == "POST":
        # Determine whether this is a login or registration POST
        # Registration fields include dept_email and reg_password
        reg_email = request.form.get('dept_email')
        reg_password = request.form.get('reg_password')
        department = request.form.get('department')

        if reg_email and reg_password:
            # Registration flow
            username = reg_email.strip()
            # check Firestore if account already exists (don't rely only on in-memory dict)
            try:
                doc_ref_check = db.collection('users').document(username)
                if doc_ref_check.get().exists:
                    flash('Account already exists. Please sign in.', 'warning')
                    return redirect(url_for('login'))
            except Exception:
                # If Firestore is unavailable, fallback to in-memory check
                if username in users:
                    flash('Account already exists. Please sign in.', 'warning')
                    return redirect(url_for('login'))

            # create hashed password, store in-memory (cache) and persist to Firestore
            hashed = generate_password_hash(reg_password)
            users[username] = hashed

            # write to Firestore (include password_hash so users persist across restarts)
            try:
                doc_ref = db.collection('users').document(username)
                doc_ref.set({
                    'name': username.split('@')[0].replace('.', ' ').title(),
                    'email': username,
                    'role': 'operator',
                    'department': department or '',
                    'status': 'active',
                    'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                    'password_hash': hashed
                })
            except Exception as e:
                print('Firestore write failed during registration:', e)

            # log the user in and redirect to Settings so user appears in User Management
            session.permanent = True
            session['user'] = username
            # store a lightweight user_info in session so Settings can show it immediately
            session['user_info'] = {
                'name': username.split('@')[0].replace('.', ' ').title(),
                'email': username,
                'role': 'operator',
                'department': department or '',
                'status': 'active',
                'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
            }
            return redirect(url_for('settings'))

        # Otherwise regular login
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # First check in-memory cache
        pwd_hash = users.get(username)
        # If not in-memory, try to read from Firestore document
        if not pwd_hash:
            try:
                doc = db.collection('users').document(username).get()
                if doc.exists:
                    data = doc.to_dict()
                    pwd_hash = data.get('password_hash')
                    if pwd_hash:
                        # cache it in-memory for this process
                        users[username] = pwd_hash
            except Exception:
                # If Firestore read fails, proceed with whatever we have (likely None)
                pwd_hash = users.get(username)

        if pwd_hash and check_password_hash(pwd_hash, password):
            session.permanent = True
            session["user"] = username
            # set lightweight session user_info immediately so Settings can
            # show the logged-in user even if Firestore read/write is slow
            try:
                session['user_info'] = {
                    'name': username.split('@')[0].replace('.', ' ').title(),
                    'email': username,
                    'role': 'admin' if username.startswith('admin') else 'operator',
                    'department': '',
                    'status': 'active',
                    'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
                }
            except Exception:
                pass
            # update or create user record in Firestore so Settings reflects logins
            try:
                doc_ref = db.collection('users').document(username)
                doc_ref.set({
                    'name': username.split('@')[0].replace('.', ' ').title(),
                    'email': username,
                    'role': 'admin' if username.startswith('admin') else 'operator',
                    'department': '',
                    'status': 'active',
                    'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
                }, merge=True)
                # try to read back the document to store in session for immediate display
                try:
                    doc = doc_ref.get()
                    if doc.exists:
                        data = doc.to_dict()
                        session['user_info'] = {
                            'name': data.get('name', username.split('@')[0].replace('.', ' ').title()),
                            'email': data.get('email', username),
                            'role': data.get('role', 'operator'),
                            'department': data.get('department', ''),
                            'status': data.get('status', 'active'),
                            'last_login': data.get('last_login', datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'))
                        }
                except Exception:
                    # non-fatal: continue without session user_info
                    pass
            except Exception as e:
                # If Firestore write fails, log to console and continue (app still works)
                print('Firestore write failed:', e)

            # redirect to Settings so the logged-in user is visible immediately
            return redirect(url_for("settings"))
        else:
            flash("Invalid email or password", "danger")
            return redirect(url_for("login"))

    return render_template("login.html")

# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    username = session["user"]
    current_user = session.get('user_info', {'name': 'Unknown', 'email': ''})

    return render_template(
        "dashboard.html",
        username=username,
        current_user=current_user,
        active_page='dashboard'  # <-- THIS IS IMPORTANT
    )

# ---------------- RISK MAPPING ----------------
@app.route("/risk_mapping")
def risk_mapping():
    if "user" not in session:
        flash("Please log in first", "warning")
        return redirect(url_for("login"))
    current_user = session.get("user_info", {})
    return render_template("risk_mapping.html", current_user=current_user, active_page="risk_mapping")

# ---------------- SETTINGS ----------------
@app.route('/settings')
def settings():
    if "user" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))
    # try to read users from Firestore
    users_list = []
    load_error = False
    try:
        # use .get() to return a list of DocumentSnapshot objects; this is
        # easier to introspect and reliably produce a list for templates.
        docs = db.collection('users').get()
        for d in docs:
            data = d.to_dict() or {}
            users_list.append({
                'name': data.get('name', ''),
                'email': data.get('email', d.id),
                'role': data.get('role', 'viewer'),
                'department': data.get('department', ''),
                'status': data.get('status', 'inactive'),
                'last_login': data.get('last_login', '')
            })
        app.logger.info('Loaded %d users from Firestore', len(users_list))
    except Exception as e:
        # Don't use a session flash for backend read failures: instead set a
        # page-local flag so the warning only appears on the Settings page.
        app.logger.error('Failed to read users from Firestore: %s', e)
        load_error = True

    # ensure the currently logged-in user (if any) is shown immediately
    user_info = session.get('user_info')
    if user_info:
        emails = [u['email'] for u in users_list]
        if user_info.get('email') not in emails:
            users_list.insert(0, user_info)

    # pass the currently logged in user and debug flag so the template can
    # optionally show admin-only actions (like the migrate button)
    return render_template('setting.html', active_page='settings', users=users_list, current_user=user_info, debug=app.debug, load_error=load_error)


@app.route('/register', methods=['GET', 'POST'])
def register():
    # If already logged-in, redirect to settings where user management is shown
    if request.method == 'GET':
        if 'user' in session:
            return redirect(url_for('settings'))
        # Render the login template but show the register form by default
        return render_template('login.html', show_register=True)

    # POST: perform registration (same flow as the inline registration on the login route)
    reg_email = request.form.get('dept_email')
    reg_password = request.form.get('reg_password')
    department = request.form.get('department')

    if reg_email and reg_password:
        username = reg_email.strip()
        if username in users:
            flash('Account already exists. Please sign in.', 'warning')
            return redirect(url_for('login'))

        # store hashed password in the in-memory users dict (demo only)
        hashed = generate_password_hash(reg_password)
        users[username] = hashed

        # write to Firestore
        try:
            doc_ref = db.collection('users').document(username)
            doc_ref.set({
                'name': username.split('@')[0].replace('.', ' ').title(),
                'email': username,
                'role': 'operator',
                'department': department or '',
                'status': 'active',
                'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                'password_hash': hashed
            })
        except Exception as e:
            print('Firestore write failed during registration:', e)

        # log the user in and redirect to Settings so user appears in User Management
        session.permanent = True
        session['user'] = username
        session['user_info'] = {
            'name': username.split('@')[0].replace('.', ' ').title(),
            'email': username,
            'role': 'operator',
            'department': department or '',
            'status': 'active',
            'last_login': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        }
        return redirect(url_for('settings'))

    flash('Please provide a valid department email and password', 'danger')
    return redirect(url_for('register'))


@app.route('/api/users')
def api_users():
    """Debug endpoint: return all users from Firestore as JSON.
    Accessible only if app.debug is True or the logged-in user is an admin.
    This is intended for development troubleshooting; do NOT enable in prod.
    """
    # simple access control: allow when debug mode or admin user
    if not app.debug:
        if 'user' not in session:
            return {'error': 'authentication required'}, 401
        # consider usernames starting with 'admin' as admin for this demo
        if not session['user'].startswith('admin'):
            return {'error': 'forbidden'}, 403

    users_out = []
    try:
        docs = db.collection('users').get()
        for d in docs:
            data = d.to_dict() or {}
            # don't include password hash unless debug mode to avoid accidental leaks
            if not app.debug and 'password_hash' in data:
                data = dict(data)
                data.pop('password_hash', None)
            users_out.append({'id': d.id, 'data': data})
        return {'users': users_out}
    except Exception as e:
        app.logger.error('api_users read failed: %s', e)
        return {'error': 'failed to read users from Firestore', 'details': str(e)}, 500


def _is_admin():
    if app.debug:
        return True
    user = session.get('user')
    return bool(user and user.startswith('admin'))




@app.route('/user/delete', methods=['POST'])
def user_delete():
    if not _is_admin():
        flash('Forbidden', 'danger')
        return redirect(url_for('settings'))
    email = request.form.get('email')
    if not email:
        flash('Missing email', 'danger')
        return redirect(url_for('settings'))
    try:
        db.collection('users').document(email).delete()
        # also remove from in-memory cache if present
        users.pop(email, None)
        flash(f'Deleted {email}', 'info')
    except Exception as e:
        app.logger.error('Failed to delete user %s: %s', email, e)
        flash('Delete failed: ' + str(e), 'danger')
    return redirect(url_for('settings'))


#  Create User
@app.route('/user/create', methods=['POST'])
def user_create():
    # Only allow admin or debug
    if not _is_admin():
        flash('Forbidden', 'danger')
        return redirect(url_for('settings'))

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip()
    role = request.form.get('role', 'viewer')
    department = request.form.get('department', '')

    if not name or not email:
        flash('Name and email are required', 'danger')
        return redirect(url_for('settings'))

    # optimistic update: cache user and set session user_info so the
    # Settings page will display the new user immediately even if Firestore
    # write fails (for example when the API is disabled)
    users[email] = users.get(email) or ''
    try:
        session['user_info'] = {
            'name': name,
            'email': email,
            'role': role,
            'department': department or '',
            'status': 'active',
            'last_login': ''
        }
    except Exception:
        # non-fatal: proceed even if session can't be written
        pass

    try:
        doc_ref = db.collection('users').document(email)
        doc_ref.set({
            'name': name,
            'email': email,
            'role': role,
            'department': department or '',
            'status': 'active',
            'last_login': ''
        }, merge=True)
        flash(f'User {email} created', 'success')
    except Exception as e:
        # Firestore failed: we already set optimistic session/cache so the
        # UI shows the user; still surface the error to the admin
        app.logger.error('Failed to create user %s: %s', email, e)
        flash('Create failed: ' + str(e), 'danger')

    return redirect(url_for('settings'))
# 🔹 Edit User
@app.route('/user/edit/<email>', methods=['GET', 'POST'])
def edit_user(email):
    # Only admins can edit users
    if not _is_admin():
        flash('Forbidden access.', 'danger')
        return redirect(url_for('settings'))

    user_ref = db.collection('users').document(email)
    user_doc = user_ref.get()

    if not user_doc.exists:
        flash('User not found.', 'danger')
        return redirect(url_for('settings'))

    user = user_doc.to_dict()

    if request.method == 'POST':
        try:
            # ✅ Update Firestore document with new form values
            user_ref.update({
                'name': request.form['name'],
                'role': request.form['role'],
                'department': request.form['department'],
                'status': request.form['status']
            })

            flash('✅ User updated successfully!', 'success')
            return redirect(url_for('settings'))  # or redirect(url_for('settings_users')) if that's your user settings tab
        except Exception as e:
            flash(f'⚠️ Failed to update user: {e}', 'danger')
            return redirect(url_for('settings'))

    # ✅ Render edit page with existing user info (used if editing via standalone page)
    return render_template('edit_user.html', user={
        'email': email,
        'name': user.get('name', ''),
        'role': user.get('role', ''),
        'department': user.get('department', ''),
        'status': user.get('status', '')
    })

# 🔹 Delete User
@app.route('/user/delete/<email>', methods=['POST'])
def delete_user(email):
    if not _is_admin():
        flash('Forbidden', 'danger')
        return redirect(url_for('settings'))
    try:
        db.collection('users').document(email).delete()
        flash('User deleted successfully!', 'success')
    except Exception as e:
        flash(f'Failed to delete user: {e}', 'danger')
    return redirect(url_for('settings'))

@app.route("/logout")
def logout():
    # Clear any pending flashed messages (e.g. backend warnings) so the
    # login page doesn't show stale alerts after a sign-out.
    session.pop('_flashes', None)
    session.pop("user", None)
    session.pop('user_info', None)
    flash("Logged out successfully", "info")
    return redirect(url_for("login"))

@app.route('/add_resident')
def add_resident():
    doc_ref = db.collection('residents').document()
    doc_ref.set({
        'name': 'Juan Dela Cruz',
        'address': 'Bay, Laguna'
    })
    return 'Resident added!'

@app.route('/emergency_response')
def emergency_response():
    if "user" not in session:
        flash("Please log in first", "warning")
        return redirect(url_for("login"))

    current_user = session.get("user_info", {})
    emergencies = []

    try:
        docs = db.collection("emergency_cases").order_by("timestamp", direction=firestore.Query.DESCENDING).get()
        for doc in docs:
            data = doc.to_dict()
            data["id"] = doc.id
            emergencies.append(data)
    except Exception as e:
        flash(f"Failed to load emergency data: {e}", "danger")

    return render_template(
        'emergency_response.html',
        current_user=current_user,
        emergencies=emergencies,
        active_page='emergency_response'
    )


# ----------- Community Reports Page -------------
@app.route("/community_reports")
def community_reports():
    reports_ref = db.collection("community_reports").order_by("date", direction=firestore.Query.DESCENDING)
    reports = []
    for doc in reports_ref.stream():
        report = doc.to_dict()
        report["id"] = doc.id
        reports.append(report)

    current_user = session.get("user_info", {})
    return render_template("community_reports.html", reports=reports, current_user=current_user)

# ----------- Submit Report -------------
@app.route("/submit_report", methods=["POST"])
def submit_report():
    if "user_info" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    title = request.form.get("title")
    category = request.form.get("category")
    priority = request.form.get("priority")
    status = request.form.get("status", "Submitted")
    location = request.form.get("location")
    description = request.form.get("description")

    current_user = session.get("user_info", {})
    reporter_name = current_user.get("name") or current_user.get("email") or "Anonymous"

    try:
        db.collection("community_reports").add({
            "title": title,
            "category": category,
            "priority": priority,
            "status": status,
            "location": location,
            "description": description,
            "reported_by": reporter_name,
            "date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        })
        flash("Report submitted successfully!", "success")
    except Exception as e:
        flash(f"Error submitting report: {e}", "danger")

    return redirect(url_for("community_reports"))


@app.route("/delete_report/<id>", methods=["POST"])
def delete_report(id):
    try:
        db.collection("community_reports").document(id).delete()
        flash("Report deleted successfully!", "info")
    except Exception as e:
        flash(f"Error deleting report: {e}", "danger")
    return redirect(url_for("community_reports"))


@app.route("/assign_report/<id>", methods=["POST"])
def assign_report(id):
    assignee = request.form.get("assignee")
    try:
        db.collection("community_reports").document(id).update({
            "assigned_to": assignee,
            "status": "In Progress"
        })
        flash(f"Report assigned to {assignee}.", "success")
    except Exception as e:
        flash(f"Error assigning report: {e}", "danger")
    return redirect(url_for("community_reports"))


# ----------- Service Request Page -------------
@app.route("/Service_Request")
def Service_Request():
    if "user" not in session:
        flash("Please login first", "warning")
        return redirect(url_for("login"))

    current_user = session.get("user_info", {})
    requests_list = []
    total_days = count = 0

    try:
        docs = db.collection("service_requests").order_by("date", direction=firestore.Query.DESCENDING).get()
        for doc in docs:
            data = doc.to_dict()
            data["id"] = doc.id
            requests_list.append(data)

            # Compute average resolution time if completed
            if data.get("status") == "Completed" and "resolved_date" in data:
                start = datetime.strptime(data["date"], "%Y-%m-%d %H:%M:%S")
                end = datetime.strptime(data["resolved_date"], "%Y-%m-%d %H:%M:%S")
                total_days += (end - start).days
                count += 1

        avg_days = round(total_days / count, 1) if count > 0 else 0
    except Exception as e:
        flash(f"Error loading service requests: {e}", "danger")
        avg_days = 0

    return render_template(
        "Service_Request.html",
        current_user=current_user,
        requests=requests_list,
        avg_days=avg_days,
        active_page="Service_Request"
    )


# ----------- Submit New Request -------------
@app.route("/submit_service_request", methods=["POST"])
def submit_service_request():
    if "user_info" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    title = request.form.get("title")
    category = request.form.get("category")
    priority = request.form.get("priority")
    location = request.form.get("location")
    contact = request.form.get("contact")
    description = request.form.get("description")

    current_user = session.get("user_info", {})
    submitted_by = current_user.get("name", "Anonymous")

    try:
        db.collection("service_requests").add({
            "title": title,
            "category": category,
            "priority": priority,
            "location": location,
            "contact": contact,
            "description": description,
            "status": "Pending",
            "submitted_by": submitted_by,
            "date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        })
        flash("Service request submitted successfully!", "success")
    except Exception as e:
        flash(f"Error submitting service request: {e}", "danger")

    return redirect(url_for("Service_Request"))



# ----------- Delete Request -------------
@app.route("/delete_service_request/<req_id>", methods=["POST"])
def delete_service_request(req_id):
    try:
        db.collection("service_requests").document(req_id).delete()
        flash("Service request deleted successfully!", "success")
    except Exception as e:
        flash(f"Error deleting service request: {e}", "danger")
    return redirect(url_for("Service_Request"))

if __name__ == "__main__":
    print("Starting Flask app...")
    app.run(debug=True)

