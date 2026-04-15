# app.py
from flask import Flask, render_template, request, session, redirect, url_for, flash
from db import get_db_connection
from query_analyzer import is_sensitive_query
from mfa import verify_otp, generate_otp

app = Flask(__name__)
# Secret key needed for session management and flash messages
app.secret_key = 'super_secret_flask_key_for_mfa'

@app.route('/', methods=['GET', 'POST'])
def login():
    """
    Handle user login. Checks credentials directly against the database in plain text.
    """
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = get_db_connection()
        if not conn:
            flash("Database connection failed. Please check db.py settings.", "error")
            return render_template('login.html')
            
        cursor = conn.cursor(dictionary=True)
        # Verify user. (No hashing is implemented as requested for simplicity)
        cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))
        user = cursor.fetchone()
        
        cursor.close()
        conn.close()
        
        if user:
            # Set up session after a successful login
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['otp_secret'] = user['otp_secret']
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')
            
    return render_template('login.html')

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    """
    Main dashboard for user query submission.
    """
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    result = None
    columns = None
    error = None
    query = ""
    
    if request.method == 'POST':
        query = request.form.get('query')
        
        if query:
            # Parse query type
            if is_sensitive_query(query):
                # Stash query, redirect to OTP page
                session['pending_query'] = query
                
                # Print OTP to console for easy testing (Requested Feature)
                current_otp = generate_otp(session['otp_secret'])
                print("\n" + "="*40)
                print(f"--- OTP REQUIRED FOR SENSITIVE QUERY ---")
                print(f"User   : {session['username']}")
                print(f"Query  : {query}")
                print(f"OTP    : {current_otp}")
                print("="*40 + "\n")
                
                return redirect(url_for('otp_verify'))
            else:
                # Direct execute for Non-sensitive query
                try:
                    conn = get_db_connection()
                    cursor = conn.cursor(dictionary=True)
                    cursor.execute(query)
                    
                    if cursor.description:
                        # Attempt to load results if it's SELECT
                        result = cursor.fetchall()
                        columns = [col[0] for col in cursor.description]
                    else:
                        # Success msg for anything non-fetching
                        conn.commit()
                        affected_rows = cursor.rowcount
                        flash(f'Non-sensitive query executed successfully. ({affected_rows} row(s) affected)', 'success')
                        
                    cursor.close()
                    conn.close()
                except Exception as e:
                    error = str(e)
                    
    # Also fetch the current state of the users table so the user can see their changes
    users_preview = None
    users_preview_cols = None
    try:
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT id, username FROM users")
            users_preview = cursor.fetchall()
            if cursor.description:
                users_preview_cols = [col[0] for col in cursor.description]
            cursor.close()
            conn.close()
    except:
        pass
                    
    return render_template('dashboard.html', result=result, columns=columns, error=error, query=query, users_preview=users_preview, users_preview_cols=users_preview_cols)

@app.route('/otp', methods=['GET', 'POST'])
def otp_verify():
    """
    OTP validation view handling.
    """
    if 'user_id' not in session or 'pending_query' not in session:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        user_otp = request.form.get('otp')
        secret = session['otp_secret']
        
        if verify_otp(secret, user_otp):
            # Safe to execute pending query after successful OTP check
            query = session['pending_query']
            result = None
            columns = None
            error = None
            try:
                conn = get_db_connection()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(query)
                
                if cursor.description:
                    # It was a SELECT query returning results
                    result = cursor.fetchall()
                    columns = [col[0] for col in cursor.description]
                    flash(f"MFA Verified. Sensitive SELECT query executed successfully.", "success")
                else:
                    # Modification queries
                    conn.commit()
                    affected_rows = cursor.rowcount
                    flash(f"MFA Verified. Sensitive query executed successfully. ({affected_rows} row(s) affected)", "success")
                
                cursor.close()
                conn.close()
                
            except Exception as e:
                error = str(e)
                
            # Discard pending query
            session.pop('pending_query', None)
            
            # Repopulate the preview (only public data)
            users_preview = None
            users_preview_cols = None
            try:
                conn = get_db_connection()
                if conn:
                    cursor = conn.cursor(dictionary=True)
                    cursor.execute("SELECT id, username FROM users")
                    users_preview = cursor.fetchall()
                    if cursor.description:
                        users_preview_cols = [col[0] for col in cursor.description]
                    cursor.close()
                    conn.close()
            except:
                pass
                
            # Render dashboard directly to show the results of the SELECT query
            return render_template('dashboard.html', query=query, result=result, columns=columns, error=error, users_preview=users_preview, users_preview_cols=users_preview_cols)
        else:
            flash('Invalid OTP. Please try again.', 'error')
            
    return render_template('otp.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
