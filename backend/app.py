import jwt
import datetime
import bcrypt
import re
from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import smtplib
from email.message import EmailMessage
import random
from db import get_db, init_db
import zipfile
import xml.etree.ElementTree as ET
from io import BytesIO
import base64
from PIL import Image
import numpy as np
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

# Load environment variables from .env file (permanent solution)
try:
    from dotenv import load_dotenv
    load_dotenv()  # This loads .env file from the current directory
except ImportError:
    pass  # python-dotenv not installed, will use system environment variables

app = Flask(__name__)
CORS(app)

SECRET_KEY = "supersecretkey"  # mettre en variable d'environnement pour prod

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    email = data.get("email")
    password = data.get("password")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    user = cursor.fetchone()

    if not user:
        return jsonify({"message": "Utilisateur inexistant"}), 401
    if user["is_blocked"]:
        return jsonify({"message": "Compte bloqué"}), 403

    if bcrypt.checkpw(password.encode(), user["password"].encode()):
        # create a 6-digit code and store hashed
        code = str(random.randint(100000, 999999))
        hashed_code = bcrypt.hashpw(code.encode(), bcrypt.gensalt()).decode()
        expires_at = (datetime.datetime.utcnow() + datetime.timedelta(minutes=5)).isoformat()

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO mfa_codes (user_id, code, expires_at, used) VALUES (?, ?, ?, 0)", (user['id'], hashed_code, expires_at))
        conn.commit()
        mfa_id = cursor.lastrowid

        # send email with code
        try:
            send_email(user['email'], 'SecureDoc Verification Code', f'Votre code de vérification est: {code}')
        except Exception as e:
            print('Sending email failed', e)

        # send a temporary mfa token so client can verify
        tmp_token = jwt.encode({"mfa_id": mfa_id, "user_id": user['id'], "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=10)}, SECRET_KEY, algorithm='HS256')
        return jsonify({"message": "MFA required", "mfa_token": tmp_token}), 200
    else:
        return jsonify({"message": "Mot de passe incorrect"}), 401

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    first_name = data.get("first_name")
    last_name = data.get("last_name")
    email = data.get("email")
    password = data.get("password")
    confirm_password = data.get("confirmPassword")
    role = data.get("role")  # manager ou employee
    address = data.get("address")
    date_of_birth = data.get("date_of_birth")

    if role not in ["manager", "employee"]:
        return jsonify({"message": "Role invalide"}), 400

    if not email or not password or not confirm_password:
        return jsonify({"message": "Champs obligatoires"}), 400

    if not first_name or not first_name.strip():
        return jsonify({"message": "Prénom obligatoire"}), 400
    if not last_name or not last_name.strip():
        return jsonify({"message": "Nom obligatoire"}), 400

    # validation email format
    if not re.match(r"\S+@\S+\.\S+", email):
        return jsonify({"message": "Email invalide"}), 400

    # verify password strength server-side
    if len(password) < 6:
        return jsonify({"message": "Le mot de passe doit contenir au moins 6 caractères."}), 400
    if not re.search(r"[A-Z]", password):
        return jsonify({"message": "Le mot de passe doit contenir au moins une lettre majuscule."}), 400
    if not re.search(r"\d", password):
        return jsonify({"message": "Le mot de passe doit contenir au moins un chiffre."}), 400
    # check confirm password
    if confirm_password is None or confirm_password != password:
        return jsonify({"message": "La confirmation du mot de passe ne correspond pas."}), 400

    # Validate address and date of birth
    if not address or not address.strip():
        return jsonify({"message": "Adresse obligatoire"}), 400
    if not date_of_birth or not date_of_birth.strip():
        return jsonify({"message": "Date de naissance obligatoire"}), 400
    # parse date
    from datetime import datetime
    try:
        dob = datetime.strptime(date_of_birth, '%Y-%m-%d')
        if dob > datetime.now():
            return jsonify({"message": "Date de naissance invalide"}), 400
        # calculate age
        today = datetime.now()
        age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
        if age < 18:
            return jsonify({"message": "Vous devez avoir au moins 18 ans."}), 400
    except Exception:
        return jsonify({"message": "Format de date de naissance invalide (YYYY-MM-DD)"}), 400

    # Hash password
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    try:
        conn = get_db()
        cursor = conn.cursor()

        # Check if email already exists
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        if cursor.fetchone():
            return jsonify({"message": "Email déjà utilisé"}), 400

        # If employee, require manager_id
        manager_id = None
        if role == "employee":
            manager_id = data.get("manager_id")
            if not manager_id:
                return jsonify({"message": "Manager obligatoire pour les employés"}), 400
            
            # Verify manager exists and is a manager/admin
            cursor.execute("SELECT role FROM users WHERE id = ?", (manager_id,))
            manager = cursor.fetchone()
            if not manager or manager['role'] not in ['manager', 'admin']:
                return jsonify({"message": "Manager invalide"}), 400

        cursor.execute("""
            INSERT INTO users (first_name, last_name, email, password, role, address, date_of_birth, manager_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (first_name, last_name, email, hashed, role, address, date_of_birth, manager_id))

        conn.commit()
        return jsonify({"message": "Utilisateur créé avec succès"}), 200

    except Exception as e:
        return jsonify({"message": "Email déjà utilisé"}), 400


def send_email(to_email, subject, body):
    # Gmail SMTP configuration (can be overridden by environment variables)
    SMTP_HOST = os.getenv('SMTP_HOST', 'smtp.gmail.com')
    SMTP_PORT = int(os.getenv('SMTP_PORT', '587'))
    SMTP_USER = os.getenv('SMTP_USER')
    SMTP_PASS = os.getenv('SMTP_PASS')
    FROM_EMAIL = os.getenv('FROM_EMAIL', SMTP_USER)

    if not SMTP_USER or not SMTP_PASS:
        raise Exception('Gmail credentials not configured. Please set SMTP_USER and SMTP_PASS environment variables.')

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = FROM_EMAIL
    msg['To'] = to_email
    msg.set_content(body)

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)


@app.route('/verify-mfa', methods=['POST'])
def verify_mfa():
    data = request.get_json()
    mfa_token = data.get('mfa_token')
    code = data.get('code')
    if not mfa_token or not code:
        return jsonify({'message': 'Champs manquants'}), 400

    try:
        payload = jwt.decode(mfa_token, SECRET_KEY, algorithms=['HS256'])
    except Exception as e:
        return jsonify({'message': 'Invalid token'}), 400

    mfa_id = payload.get('mfa_id')
    user_id = payload.get('user_id')
    if not mfa_id or not user_id:
        return jsonify({'message': 'Invalid token payload'}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute('SELECT id, code, expires_at, used FROM mfa_codes WHERE id=? AND user_id=?', (mfa_id, user_id))
    row = cur.fetchone()
    if not row:
        return jsonify({'message': 'Code non trouvé'}), 400
    if row['used']:
        return jsonify({'message': 'Code déjà utilisé'}), 400
    expires_at = datetime.datetime.fromisoformat(row['expires_at'])
    if expires_at < datetime.datetime.utcnow():
        return jsonify({'message': 'Code expiré'}), 400

    if not bcrypt.checkpw(code.encode(), row['code'].encode()):
        return jsonify({'message': 'Code invalide'}), 400

    # mark used
    cur.execute('UPDATE mfa_codes SET used=1 WHERE id=?', (mfa_id,))
    conn.commit()

    # issue final token (auth)
    # load user role and check if employee is approved
    cur.execute('SELECT role, approved FROM users WHERE id=?', (user_id,))
    user = cur.fetchone()
    role = user['role'] if user else 'employee'
    
    # Create token (always create token, but check approval before redirect)
    auth_token = jwt.encode({'user_id': user_id, 'role': role, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)}, SECRET_KEY, algorithm='HS256')
    
    # Check if employee is approved
    if role == 'employee' and user and not user['approved']:
        return jsonify({
            'message': 'Votre demande d\'accès est en attente d\'approbation par un manager',
            'token': auth_token,
            'needs_approval': True
        }), 200
    
    return jsonify({'message': 'Authenticated', 'token': auth_token}), 200


@app.route('/resend-mfa', methods=['POST'])
def resend_mfa():
    data = request.get_json()
    mfa_token = data.get('mfa_token')
    if not mfa_token:
        return jsonify({'message': 'mfa_token manquant'}), 400
    try:
        payload = jwt.decode(mfa_token, SECRET_KEY, algorithms=['HS256'])
    except Exception:
        return jsonify({'message': 'Invalid token'}), 400
    user_id = payload.get('user_id')
    if not user_id:
        return jsonify({'message': 'Invalid token'}), 400

    # generate new code, store, send email and return new mfa_token
    code = str(random.randint(100000, 999999))
    hashed_code = bcrypt.hashpw(code.encode(), bcrypt.gensalt()).decode()
    expires_at = (datetime.datetime.utcnow() + datetime.timedelta(minutes=5)).isoformat()
    conn = get_db()
    cur = conn.cursor()
    # insert new code
    cur.execute('INSERT INTO mfa_codes (user_id, code, expires_at, used) VALUES (?, ?, ?, 0)', (user_id, hashed_code, expires_at))
    conn.commit()
    mfa_id = cur.lastrowid
    cur.execute('SELECT email FROM users WHERE id=?', (user_id,))
    user = cur.fetchone()
    try:
        send_email(user['email'], 'SecureDoc Verification Code', f'Votre code de vérification est: {code}')
    except Exception as e:
        print('Sending email failed resend:', e)

    tmp_token = jwt.encode({"mfa_id": mfa_id, "user_id": user_id, "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=10)}, SECRET_KEY, algorithm='HS256')
    return jsonify({'message': 'Code renvoyé', 'mfa_token': tmp_token}), 200


# Caesar cipher encryption function
def encrypt_text(text):
    """Encrypt text using Caesar cipher (ASCII +10, letters only)"""
    encrypted = ""
    for char in text:
        # Only encrypt letters (a-z, A-Z)
        if ('a' <= char <= 'z') or ('A' <= char <= 'Z'):
            ascii_code = ord(char)
            # Add 10 to ASCII code
            ascii_code += 10
            # Wrap around if needed
            if 'a' <= char <= 'z':
                if ascii_code > ord('z'):
                    ascii_code -= 26
            else:
                if ascii_code > ord('Z'):
                    ascii_code -= 26
            encrypted += chr(ascii_code)
        else:
            # Keep non-letter characters as is
            encrypted += char
    return encrypted


# Caesar cipher decryption function
def decrypt_text(text):
    """Decrypt text using Caesar cipher (reverse of encryption)"""
    decrypted = ""
    for char in text:
        # Only decrypt letters (a-z, A-Z)
        if ('a' <= char <= 'z') or ('A' <= char <= 'Z'):
            ascii_code = ord(char)
            # Subtract 10 from ASCII code
            ascii_code -= 10
            # Wrap around if needed
            if 'a' <= char <= 'z':
                if ascii_code < ord('a'):
                    ascii_code += 26
            else:
                if ascii_code < ord('A'):
                    ascii_code += 26
            decrypted += chr(ascii_code)
        else:
            # Keep non-letter characters as is
            decrypted += char
    return decrypted


# Extract text from Word file
def extract_text_from_word(file_content, filename):
    """Extract text from .docx or .doc file"""
    extracted_text = ""
    
    if filename.endswith('.docx'):
        # .docx is a ZIP archive containing XML files
        try:
            zip_file = zipfile.ZipFile(BytesIO(file_content))
            # Read the main document XML
            xml_content = zip_file.read('word/document.xml')
            root = ET.fromstring(xml_content)
            
            # Extract text from <w:t> elements
            for t_elem in root.iter():
                if t_elem.tag.endswith('}t'):  # namespace: {namespace}t
                    if t_elem.text:
                        extracted_text += t_elem.text + " "
        except Exception as e:
            print(f"Error extracting from .docx: {e}")
            # Fallback: try to extract readable text
            try:
                text = file_content.decode('utf-8', errors='ignore')
                readable = re.findall(r'[a-zA-Z]{4,}', text)
                extracted_text = " ".join(readable)
            except:
                pass
    else:
        # .doc format (older binary format) - basic extraction
        try:
            text = file_content.decode('latin1', errors='ignore')
            # Extract readable ASCII text
            readable = re.findall(r'[a-zA-Z]{4,}', text)
            extracted_text = " ".join(readable)
        except:
            pass
    
    return extracted_text


@app.route('/encrypt-word', methods=['POST'])
def encrypt_word():
    """Encrypt text from uploaded Word file"""
    if 'file' not in request.files:
        return jsonify({'message': 'No file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'message': 'No file selected'}), 400
    
    if not (file.filename.endswith('.docx') or file.filename.endswith('.doc')):
        return jsonify({'message': 'Please upload a Word file (.docx or .doc)'}), 400
    
    try:
        # Read file content
        file_content = file.read()
        
        # Extract text from Word file
        extracted_text = extract_text_from_word(file_content, file.filename)
        
        if len(extracted_text) < 10:
            return jsonify({'message': 'Could not extract text from Word file'}), 400
        
        # Encrypt the text
        encrypted_text = encrypt_text(extracted_text)
        
        return jsonify({
            'message': 'Word file encrypted successfully',
            'encrypted_text': encrypted_text
        }), 200
        
    except Exception as e:
        print(f"Error processing Word file: {e}")
        return jsonify({'message': 'Error processing Word file'}), 500


@app.route('/decrypt-word', methods=['POST'])
def decrypt_word():
    """Decrypt encrypted text"""
    data = request.get_json()
    encrypted_text = data.get('encrypted_text')
    
    if not encrypted_text:
        return jsonify({'message': 'No encrypted text provided'}), 400
    
    try:
        # Decrypt the text
        decrypted_text = decrypt_text(encrypted_text)
        
        return jsonify({
            'message': 'Text decrypted successfully',
            'decrypted_text': decrypted_text
        }), 200
        
    except Exception as e:
        print(f"Error decrypting text: {e}")
        return jsonify({'message': 'Error decrypting text'}), 500


@app.route('/encrypt-image', methods=['POST'])
def encrypt_image():
    """Encrypt image by modifying pixel colors"""
    if 'file' not in request.files:
        return jsonify({'message': 'No file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'message': 'No file selected'}), 400
    
    if not file.content_type or not file.content_type.startswith('image/'):
        return jsonify({'message': 'Please upload an image file'}), 400
    
    try:
        # Read image file
        image = Image.open(BytesIO(file.read()))
        
        # Convert to RGB if needed (handles RGBA, P, etc.)
        if image.mode != 'RGB':
            image = image.convert('RGB')
        
        # Convert to numpy array for easier manipulation
        img_array = np.array(image)
        
        # Encrypt each pixel
        fixed_number = 10  # Fixed number to add first
        height, width = img_array.shape[:2]
        
        for y in range(height):
            for x in range(width):
                # Get random number between 0 and 200
                random_value = random.randint(0, 200)
                
                # Change RGB values: first add fixed number (10), then add random number (0-200)
                # Red channel
                img_array[y, x, 0] = min(255, img_array[y, x, 0] + fixed_number + random_value)
                # Green channel
                img_array[y, x, 1] = min(255, img_array[y, x, 1] + fixed_number + random_value)
                # Blue channel
                img_array[y, x, 2] = min(255, img_array[y, x, 2] + fixed_number + random_value)
        
        # Convert back to PIL Image
        encrypted_image = Image.fromarray(img_array.astype('uint8'))
        
        # Convert to base64 for sending to frontend
        output = BytesIO()
        encrypted_image.save(output, format='PNG')
        output.seek(0)
        image_base64 = base64.b64encode(output.read()).decode('utf-8')
        
        return jsonify({
            'message': 'Image encrypted successfully',
            'encrypted_image': f'data:image/png;base64,{image_base64}'
        }), 200
        
    except Exception as e:
        print(f"Error processing image: {e}")
        return jsonify({'message': f'Error processing image: {str(e)}'}), 500


def verify_token():
    """Helper function to verify JWT token from request"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return None
    
    token = auth_header.split(' ')[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
        return payload
    except Exception:
        return None


@app.route('/get-employees', methods=['GET'])
def get_employees():
    """Get list of employees for the current manager"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only managers and admins can see employees
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # For managers, get only their employees. For admins, get all employees
        if role == 'manager':
            cursor.execute("""
                SELECT id, email, first_name, last_name 
                FROM users 
                WHERE role = 'employee' AND manager_id = ? AND is_blocked = 0
                ORDER BY last_name, first_name
            """, (user_id,))
        else:  # admin
            cursor.execute("""
                SELECT id, email, first_name, last_name 
                FROM users 
                WHERE role = 'employee' AND is_blocked = 0
                ORDER BY last_name, first_name
            """)
        employees = cursor.fetchall()
        
        employee_list = []
        for emp in employees:
            # Count messages sent by this employee
            cursor.execute("""
                SELECT COUNT(*) as message_count 
                FROM messages 
                WHERE sender_id = ?
            """, (emp['id'],))
            message_count = cursor.fetchone()['message_count']
            
            employee_list.append({
                'id': emp['id'],
                'email': emp['email'],
                'first_name': emp['first_name'],
                'last_name': emp['last_name'],
                'name': f"{emp['first_name']} {emp['last_name']}",
                'message_count': message_count
            })
        
        return jsonify({'employees': employee_list}), 200
        
    except Exception as e:
        print(f"Error getting employees: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des employés'}), 500


@app.route('/send-document', methods=['POST'])
def send_document():
    """Send encrypted document to employees"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only managers and admins can send documents
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    data = request.get_json()
    document_type = data.get('document_type')  # 'word' or 'image'
    document_content = data.get('document_content')  # encrypted text or base64 image
    document_name = data.get('document_name', 'Document chiffré')
    recipient_ids = data.get('recipient_ids', [])  # list of employee IDs
    
    if not document_type or not document_content or not recipient_ids:
        return jsonify({'message': 'Données manquantes'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        created_at = datetime.datetime.utcnow().isoformat()
        
        # Send document to each recipient
        for recipient_id in recipient_ids:
            cursor.execute("""
                INSERT INTO shared_documents 
                (sender_id, recipient_id, document_type, document_content, document_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (user_id, recipient_id, document_type, document_content, document_name, created_at))
        
        conn.commit()
        
        # Get sender name
        cursor.execute("SELECT first_name, last_name FROM users WHERE id=?", (user_id,))
        sender = cursor.fetchone()
        sender_name = f"{sender['first_name']} {sender['last_name']}" if sender else "Manager"
        
        # Send email notification to each recipient
        for recipient_id in recipient_ids:
            cursor.execute("SELECT email, first_name FROM users WHERE id=?", (recipient_id,))
            recipient = cursor.fetchone()
            if recipient:
                try:
                    subject = f"Nouveau document chiffré de {sender_name}"
                    body = f"Bonjour {recipient['first_name']},\n\nVous avez reçu un nouveau document chiffré de {sender_name}.\n\nConnectez-vous à votre compte pour le consulter."
                    send_email(recipient['email'], subject, body)
                except Exception as e:
                    print(f"Error sending email to {recipient['email']}: {e}")
        
        return jsonify({
            'message': f'Document envoyé avec succès à {len(recipient_ids)} employé(s)'
        }), 200
        
    except Exception as e:
        print(f"Error sending document: {e}")
        return jsonify({'message': 'Erreur lors de l\'envoi du document'}), 500


@app.route('/request-access', methods=['POST'])
def request_access():
    """Employee requests access to dashboard"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only employees can request access
    if role != 'employee':
        return jsonify({'message': 'Seuls les employés peuvent demander l\'accès'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Check if already approved
        cursor.execute('SELECT approved FROM users WHERE id=?', (user_id,))
        user = cursor.fetchone()
        if user and user['approved']:
            return jsonify({'message': 'Vous avez déjà accès au dashboard'}), 400
        
        # Check if there's already a pending request
        cursor.execute('SELECT id FROM access_requests WHERE employee_id=? AND status=?', (user_id, 'pending'))
        existing = cursor.fetchone()
        if existing:
            return jsonify({'message': 'Vous avez déjà une demande en attente'}), 400
        
        # Create access request (without specific manager - all managers can see it)
        requested_at = datetime.datetime.utcnow().isoformat()
        cursor.execute("""
            INSERT INTO access_requests (employee_id, status, requested_at)
            VALUES (?, ?, ?)
        """, (user_id, 'pending', requested_at))
        
        conn.commit()
        
        return jsonify({'message': 'Demande d\'accès envoyée avec succès'}), 200
        
    except Exception as e:
        print(f"Error creating access request: {e}")
        return jsonify({'message': 'Erreur lors de la création de la demande'}), 500


@app.route('/get-access-requests', methods=['GET'])
def get_access_requests():
    """Get all pending access requests for managers"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    role = payload.get('role')
    
    # Only managers and admins can see requests
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get all pending requests with employee info
        cursor.execute("""
            SELECT ar.id, ar.employee_id, ar.status, ar.requested_at,
                   u.email, u.first_name, u.last_name
            FROM access_requests ar
            JOIN users u ON ar.employee_id = u.id
            WHERE ar.status = 'pending'
            ORDER BY ar.requested_at DESC
        """)
        requests = cursor.fetchall()
        
        request_list = []
        for req in requests:
            request_list.append({
                'id': req['id'],
                'employee_id': req['employee_id'],
                'employee_name': f"{req['first_name']} {req['last_name']}",
                'employee_email': req['email'],
                'requested_at': req['requested_at'],
                'status': req['status']
            })
        
        return jsonify({'requests': request_list}), 200
        
    except Exception as e:
        print(f"Error getting access requests: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des demandes'}), 500


@app.route('/respond-access-request', methods=['POST'])
def respond_access_request():
    """Manager responds to access request (approve or reject)"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    manager_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only managers and admins can respond
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    data = request.get_json()
    request_id = data.get('request_id')
    action = data.get('action')  # 'approve' or 'reject'
    
    if not request_id or action not in ['approve', 'reject']:
        return jsonify({'message': 'Données invalides'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get the request
        cursor.execute('SELECT employee_id, status FROM access_requests WHERE id=?', (request_id,))
        req = cursor.fetchone()
        if not req:
            return jsonify({'message': 'Demande non trouvée'}), 404
        
        if req['status'] != 'pending':
            return jsonify({'message': 'Cette demande a déjà été traitée'}), 400
        
        responded_at = datetime.datetime.utcnow().isoformat()
        
        if action == 'approve':
            # Update request status
            cursor.execute("""
                UPDATE access_requests 
                SET status=?, manager_id=?, responded_at=?
                WHERE id=?
            """, ('approved', manager_id, responded_at, request_id))
            
            # Approve the employee
            cursor.execute('UPDATE users SET approved=1 WHERE id=?', (req['employee_id'],))
            
            # Get employee email for notification
            cursor.execute('SELECT email, first_name FROM users WHERE id=?', (req['employee_id'],))
            employee = cursor.fetchone()
            if employee:
                try:
                    subject = "Demande d'accès approuvée"
                    body = f"Bonjour {employee['first_name']},\n\nVotre demande d'accès au dashboard a été approuvée. Vous pouvez maintenant vous connecter."
                    send_email(employee['email'], subject, body)
                except Exception as e:
                    print(f"Error sending approval email: {e}")
            
            conn.commit()
            return jsonify({'message': 'Demande approuvée avec succès'}), 200
        else:
            # Reject the request
            cursor.execute("""
                UPDATE access_requests 
                SET status=?, manager_id=?, responded_at=?
                WHERE id=?
            """, ('rejected', manager_id, responded_at, request_id))
            
            # Get employee email for notification
            cursor.execute('SELECT email, first_name FROM users WHERE id=?', (req['employee_id'],))
            employee = cursor.fetchone()
            if employee:
                try:
                    subject = "Demande d'accès refusée"
                    body = f"Bonjour {employee['first_name']},\n\nVotre demande d'accès au dashboard a été refusée. Veuillez contacter votre manager pour plus d'informations."
                    send_email(employee['email'], subject, body)
                except Exception as e:
                    print(f"Error sending rejection email: {e}")
            
            conn.commit()
            return jsonify({'message': 'Demande refusée'}), 200
        
    except Exception as e:
        print(f"Error responding to access request: {e}")
        return jsonify({'message': 'Erreur lors du traitement de la demande'}), 500


@app.route('/get-received-documents', methods=['GET'])
def get_received_documents():
    """Get documents received by employee"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only employees can see their received documents
    if role != 'employee':
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get all documents sent to this employee
        cursor.execute("""
            SELECT sd.id, sd.document_type, sd.document_content, sd.document_name, sd.created_at,
                   u.first_name, u.last_name
            FROM shared_documents sd
            JOIN users u ON sd.sender_id = u.id
            WHERE sd.recipient_id = ?
            ORDER BY sd.created_at DESC
        """, (user_id,))
        documents = cursor.fetchall()
        
        document_list = []
        for doc in documents:
            document_list.append({
                'id': doc['id'],
                'type': doc['document_type'],
                'content': doc['document_content'],
                'name': doc['document_name'],
                'sender': f"{doc['first_name']} {doc['last_name']}",
                'created_at': doc['created_at']
            })
        
        return jsonify({'documents': document_list}), 200
        
    except Exception as e:
        print(f"Error getting received documents: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des documents'}), 500


# Encryption functions
def encrypt_aes(text):
    """Encrypt text using AES (Fernet)"""
    key = Fernet.generate_key()
    fernet = Fernet(key)
    encrypted = fernet.encrypt(text.encode())
    return encrypted.decode(), key.decode()


def decrypt_aes(encrypted_text, key):
    """Decrypt text using AES (Fernet)"""
    fernet = Fernet(key.encode())
    decrypted = fernet.decrypt(encrypted_text.encode())
    return decrypted.decode()


def encrypt_rsa(text):
    """Encrypt text using RSA"""
    # Generate RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    
    # Encrypt with public key
    encrypted = public_key.encrypt(
        text.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Serialize keys
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()
    
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    
    return base64.b64encode(encrypted).decode(), private_key_pem, public_key_pem


def decrypt_rsa(encrypted_text, private_key_pem):
    """Decrypt text using RSA"""
    # Deserialize private key
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode(),
        password=None,
        backend=default_backend()
    )
    
    # Decrypt
    encrypted_bytes = base64.b64decode(encrypted_text)
    decrypted = private_key.decrypt(
        encrypted_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    return decrypted.decode()


@app.route('/encrypt-message', methods=['POST'])
def encrypt_message():
    """Encrypt message with AES or RSA"""
    data = request.get_json()
    message_text = data.get('message_text')
    encryption_type = data.get('encryption_type')  # 'aes' or 'rsa'
    
    if not message_text or not encryption_type:
        return jsonify({'message': 'Données manquantes'}), 400
    
    if encryption_type not in ['aes', 'rsa']:
        return jsonify({'message': 'Type de chiffrement invalide'}), 400
    
    try:
        if encryption_type == 'aes':
            encrypted_text, key = encrypt_aes(message_text)
            return jsonify({
                'encrypted_text': encrypted_text,
                'encryption_key': key,
                'encryption_type': 'aes'
            }), 200
        else:  # rsa
            encrypted_text, private_key, public_key = encrypt_rsa(message_text)
            return jsonify({
                'encrypted_text': encrypted_text,
                'encryption_key': private_key,  # Manager needs private key to decrypt
                'public_key': public_key,
                'encryption_type': 'rsa'
            }), 200
    except Exception as e:
        print(f"Error encrypting message: {e}")
        return jsonify({'message': 'Erreur lors du chiffrement'}), 500


@app.route('/send-message', methods=['POST'])
def send_message():
    """Send encrypted message to manager"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    sender_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only employees can send messages to managers
    if role != 'employee':
        return jsonify({'message': 'Seuls les employés peuvent envoyer des messages'}), 403
    
    data = request.get_json()
    message_text = data.get('message_text')
    encryption_type = data.get('encryption_type')
    encryption_key = data.get('encryption_key')
    
    if not message_text or not encryption_type or not encryption_key:
        return jsonify({'message': 'Données manquantes'}), 400
    
    # Get the employee's assigned manager
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT manager_id FROM users WHERE id=?', (sender_id,))
        employee = cursor.fetchone()
        
        if not employee or not employee['manager_id']:
            return jsonify({'message': 'Aucun manager assigné. Veuillez contacter l\'administrateur.'}), 400
        
        recipient_id = employee['manager_id']
        
        # Verify recipient is a manager
        cursor.execute('SELECT role FROM users WHERE id=?', (recipient_id,))
        recipient = cursor.fetchone()
        if not recipient or recipient['role'] not in ['manager', 'admin']:
            return jsonify({'message': 'Le manager assigné n\'est pas valide'}), 400
        
        # Store message
        created_at = datetime.datetime.utcnow().isoformat()
        cursor.execute("""
            INSERT INTO messages (sender_id, recipient_id, message_text, encryption_type, encryption_key, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (sender_id, recipient_id, message_text, encryption_type, encryption_key, created_at))
        
        conn.commit()
        
        # Get sender and recipient names for email
        cursor.execute('SELECT first_name, last_name, email FROM users WHERE id=?', (sender_id,))
        sender = cursor.fetchone()
        cursor.execute('SELECT first_name, email FROM users WHERE id=?', (recipient_id,))
        recipient_info = cursor.fetchone()
        
        # Send email notification
        if recipient_info:
            try:
                subject = f"Nouveau message de {sender['first_name']} {sender['last_name']}"
                body = f"Bonjour {recipient_info['first_name']},\n\nVous avez reçu un nouveau message chiffré de {sender['first_name']} {sender['last_name']}.\n\nConnectez-vous à votre compte pour le consulter."
                send_email(recipient_info['email'], subject, body)
            except Exception as e:
                print(f"Error sending email: {e}")
        
        return jsonify({'message': 'Message envoyé avec succès'}), 200
        
    except Exception as e:
        print(f"Error sending message: {e}")
        return jsonify({'message': 'Erreur lors de l\'envoi du message'}), 500


@app.route('/get-messages', methods=['GET'])
def get_messages():
    """Get messages received by manager"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only managers and admins can see messages
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get all messages sent to this manager
        cursor.execute("""
            SELECT m.id, m.message_text, m.encryption_type, m.encryption_key, m.created_at,
                   u.first_name, u.last_name, u.email
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.recipient_id = ?
            ORDER BY m.created_at DESC
        """, (user_id,))
        messages = cursor.fetchall()
        
        message_list = []
        for msg in messages:
            # Decrypt message for manager
            decrypted_text = ""
            try:
                if msg['encryption_type'] == 'aes':
                    decrypted_text = decrypt_aes(msg['message_text'], msg['encryption_key'])
                else:  # rsa
                    decrypted_text = decrypt_rsa(msg['message_text'], msg['encryption_key'])
            except Exception as e:
                print(f"Error decrypting message {msg['id']}: {e}")
                decrypted_text = "[Erreur de déchiffrement]"
            
            message_list.append({
                'id': msg['id'],
                'sender_name': f"{msg['first_name']} {msg['last_name']}",
                'sender_email': msg['email'],
                'decrypted_text': decrypted_text,
                'encryption_type': msg['encryption_type'],
                'created_at': msg['created_at']
            })
        
        return jsonify({'messages': message_list}), 200
        
    except Exception as e:
        print(f"Error getting messages: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des messages'}), 500


@app.route('/get-managers-for-registration', methods=['GET'])
def get_managers_for_registration():
    """Get list of managers for employee registration (no auth required)"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get all managers and admins
        cursor.execute("""
            SELECT id, email, first_name, last_name 
            FROM users 
            WHERE role IN ('manager', 'admin') AND is_blocked = 0
            ORDER BY last_name, first_name
        """)
        managers = cursor.fetchall()
        
        manager_list = []
        for mgr in managers:
            manager_list.append({
                'id': mgr['id'],
                'email': mgr['email'],
                'name': f"{mgr['first_name']} {mgr['last_name']}"
            })
        
        return jsonify({'managers': manager_list}), 200
        
    except Exception as e:
        print(f"Error getting managers: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des managers'}), 500


@app.route('/get-manager', methods=['GET'])
def get_manager():
    """Get the assigned manager for the current employee"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only employees can see their manager
    if role != 'employee':
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get the employee's manager_id
        cursor.execute('SELECT manager_id FROM users WHERE id=?', (user_id,))
        employee = cursor.fetchone()
        
        if not employee or not employee['manager_id']:
            return jsonify({
                'message': 'Aucun manager assigné',
                'manager': None
            }), 200
        
        # Get manager details
        cursor.execute("""
            SELECT id, email, first_name, last_name 
            FROM users 
            WHERE id = ? AND role IN ('manager', 'admin') AND is_blocked = 0
        """, (employee['manager_id'],))
        manager = cursor.fetchone()
        
        if not manager:
            return jsonify({
                'message': 'Manager non trouvé',
                'manager': None
            }), 200
        
        manager_info = {
            'id': manager['id'],
            'email': manager['email'],
            'name': f"{manager['first_name']} {manager['last_name']}"
        }
        
        return jsonify({'manager': manager_info}), 200
        
    except Exception as e:
        print(f"Error getting manager: {e}")
        return jsonify({'message': 'Erreur lors de la récupération du manager'}), 500


@app.route('/delete-employee', methods=['DELETE'])
def delete_employee():
    """Delete an employee from the database"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    role = payload.get('role')
    
    # Only managers and admins can delete employees
    if role not in ['manager', 'admin']:
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    data = request.get_json()
    employee_id = data.get('employee_id')
    
    if not employee_id:
        return jsonify({'message': 'ID employé manquant'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Verify the employee exists and belongs to this manager (if manager, not admin)
        if role == 'manager':
            cursor.execute("""
                SELECT id, first_name, last_name 
                FROM users 
                WHERE id = ? AND role = 'employee' AND manager_id = ?
            """, (employee_id, user_id))
        else:  # admin can delete any employee
            cursor.execute("""
                SELECT id, first_name, last_name 
                FROM users 
                WHERE id = ? AND role = 'employee'
            """, (employee_id,))
        
        employee = cursor.fetchone()
        
        if not employee:
            return jsonify({'message': 'Employé non trouvé ou vous n\'avez pas l\'autorisation de le supprimer'}), 404
        
        # Delete related data first (to maintain referential integrity)
        # Delete messages sent by this employee
        cursor.execute("DELETE FROM messages WHERE sender_id = ?", (employee_id,))
        # Delete messages received by this employee
        cursor.execute("DELETE FROM messages WHERE recipient_id = ?", (employee_id,))
        # Delete shared documents sent by this employee
        cursor.execute("DELETE FROM shared_documents WHERE sender_id = ?", (employee_id,))
        # Delete shared documents received by this employee
        cursor.execute("DELETE FROM shared_documents WHERE recipient_id = ?", (employee_id,))
        # Delete access requests from this employee
        cursor.execute("DELETE FROM access_requests WHERE employee_id = ?", (employee_id,))
        # Delete MFA codes for this employee
        cursor.execute("DELETE FROM mfa_codes WHERE user_id = ?", (employee_id,))
        
        # Finally, delete the employee
        cursor.execute("DELETE FROM users WHERE id = ?", (employee_id,))
        
        conn.commit()
        
        return jsonify({
            'message': f'Employé {employee["first_name"]} {employee["last_name"]} supprimé avec succès'
        }), 200
        
    except Exception as e:
        print(f"Error deleting employee: {e}")
        try:
            conn.rollback()
        except:
            pass
        return jsonify({'message': 'Erreur lors de la suppression de l\'employé'}), 500


@app.route('/get-managers', methods=['GET'])
def get_managers():
    """Get list of all managers for admin"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    role = payload.get('role')
    
    # Only admins can see all managers
    if role != 'admin':
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get all managers
        cursor.execute("""
            SELECT id, email, first_name, last_name 
            FROM users 
            WHERE role = 'manager' AND is_blocked = 0
            ORDER BY last_name, first_name
        """)
        managers = cursor.fetchall()
        
        manager_list = []
        for mgr in managers:
            # Count employees managed by this manager
            cursor.execute("""
                SELECT COUNT(*) as employee_count 
                FROM users 
                WHERE manager_id = ? AND role = 'employee'
            """, (mgr['id'],))
            employee_count = cursor.fetchone()['employee_count']
            
            # Count messages received by this manager
            cursor.execute("""
                SELECT COUNT(*) as message_count 
                FROM messages 
                WHERE recipient_id = ?
            """, (mgr['id'],))
            message_count = cursor.fetchone()['message_count']
            
            manager_list.append({
                'id': mgr['id'],
                'email': mgr['email'],
                'first_name': mgr['first_name'],
                'last_name': mgr['last_name'],
                'name': f"{mgr['first_name']} {mgr['last_name']}",
                'employee_count': employee_count,
                'message_count': message_count
            })
        
        return jsonify({'managers': manager_list}), 200
        
    except Exception as e:
        print(f"Error getting managers: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des managers'}), 500


@app.route('/delete-manager', methods=['DELETE'])
def delete_manager():
    """Delete a manager from the database (admin only)"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    role = payload.get('role')
    
    # Only admins can delete managers
    if role != 'admin':
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    data = request.get_json()
    manager_id = data.get('manager_id')
    
    if not manager_id:
        return jsonify({'message': 'ID manager manquant'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Verify the manager exists
        cursor.execute("""
            SELECT id, first_name, last_name 
            FROM users 
            WHERE id = ? AND role = 'manager'
        """, (manager_id,))
        
        manager = cursor.fetchone()
        
        if not manager:
            return jsonify({'message': 'Manager non trouvé'}), 404
        
        # Check if manager has employees - if yes, reassign them or prevent deletion
        cursor.execute("SELECT COUNT(*) as count FROM users WHERE manager_id = ? AND role = 'employee'", (manager_id,))
        employee_count = cursor.fetchone()['count']
        
        if employee_count > 0:
            return jsonify({
                'message': f'Impossible de supprimer ce manager car il gère {employee_count} employé(s). Veuillez d\'abord réassigner les employés à un autre manager.'
            }), 400
        
        # Delete related data first (to maintain referential integrity)
        # Delete messages sent by this manager
        cursor.execute("DELETE FROM messages WHERE sender_id = ?", (manager_id,))
        # Delete messages received by this manager
        cursor.execute("DELETE FROM messages WHERE recipient_id = ?", (manager_id,))
        # Delete shared documents sent by this manager
        cursor.execute("DELETE FROM shared_documents WHERE sender_id = ?", (manager_id,))
        # Delete shared documents received by this manager
        cursor.execute("DELETE FROM shared_documents WHERE recipient_id = ?", (manager_id,))
        # Delete access requests managed by this manager
        cursor.execute("DELETE FROM access_requests WHERE manager_id = ?", (manager_id,))
        # Delete MFA codes for this manager
        cursor.execute("DELETE FROM mfa_codes WHERE user_id = ?", (manager_id,))
        
        # Finally, delete the manager
        cursor.execute("DELETE FROM users WHERE id = ?", (manager_id,))
        
        conn.commit()
        
        return jsonify({
            'message': f'Manager {manager["first_name"]} {manager["last_name"]} supprimé avec succès'
        }), 200
        
    except Exception as e:
        print(f"Error deleting manager: {e}")
        try:
            conn.rollback()
        except:
            pass
        return jsonify({'message': 'Erreur lors de la suppression du manager'}), 500


@app.route('/get-profile', methods=['GET'])
def get_profile():
    """Get current user's profile data"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, email, first_name, last_name, address, date_of_birth 
            FROM users 
            WHERE id = ?
        """, (user_id,))
        
        user = cursor.fetchone()
        
        if not user:
            return jsonify({'message': 'Utilisateur non trouvé'}), 404
        
        profile_data = {
            'id': user['id'],
            'email': user['email'],
            'first_name': user['first_name'],
            'last_name': user['last_name'],
            'address': user['address'],
            'date_of_birth': user['date_of_birth']
        }
        
        return jsonify({'profile': profile_data}), 200
        
    except Exception as e:
        print(f"Error getting profile: {e}")
        return jsonify({'message': 'Erreur lors de la récupération du profil'}), 500


@app.route('/update-profile', methods=['PUT'])
def update_profile():
    """Update current user's profile data"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    user_id = payload.get('user_id')
    data = request.get_json()
    
    email = data.get('email')
    date_of_birth = data.get('date_of_birth')
    password = data.get('password')
    confirm_password = data.get('confirm_password')
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get current user data
        cursor.execute("SELECT email FROM users WHERE id = ?", (user_id,))
        current_user = cursor.fetchone()
        
        if not current_user:
            return jsonify({'message': 'Utilisateur non trouvé'}), 404
        
        updates = []
        values = []
        
        # Update email if provided and different
        if email and email != current_user['email']:
            # Validate email format
            if not re.match(r"\S+@\S+\.\S+", email):
                return jsonify({"message": "Email invalide"}), 400
            
            # Check if email already exists
            cursor.execute("SELECT id FROM users WHERE email = ? AND id != ?", (email, user_id))
            if cursor.fetchone():
                return jsonify({"message": "Email déjà utilisé"}), 400
            
            updates.append("email = ?")
            values.append(email)
        
        # Update date of birth if provided
        if date_of_birth:
            # Validate date format
            from datetime import datetime
            try:
                dob = datetime.strptime(date_of_birth, '%Y-%m-%d')
                if dob > datetime.now():
                    return jsonify({"message": "Date de naissance invalide"}), 400
                # calculate age
                today = datetime.now()
                age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
                if age < 18:
                    return jsonify({"message": "Vous devez avoir au moins 18 ans."}), 400
            except Exception:
                return jsonify({"message": "Format de date de naissance invalide (YYYY-MM-DD)"}), 400
            
            updates.append("date_of_birth = ?")
            values.append(date_of_birth)
        
        # Update password if provided
        if password:
            if not confirm_password:
                return jsonify({"message": "Confirmation du mot de passe requise"}), 400
            
            if password != confirm_password:
                return jsonify({"message": "La confirmation du mot de passe ne correspond pas."}), 400
            
            # Verify password strength
            if len(password) < 6:
                return jsonify({"message": "Le mot de passe doit contenir au moins 6 caractères."}), 400
            if not re.search(r"[A-Z]", password):
                return jsonify({"message": "Le mot de passe doit contenir au moins une lettre majuscule."}), 400
            if not re.search(r"\d", password):
                return jsonify({"message": "Le mot de passe doit contenir au moins un chiffre."}), 400
            
            # Hash new password
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
            updates.append("password = ?")
            values.append(hashed)
        
        # If no updates, return
        if not updates:
            return jsonify({"message": "Aucune modification à apporter"}), 400
        
        # Add user_id for WHERE clause
        values.append(user_id)
        
        # Build and execute update query
        query = f"UPDATE users SET {', '.join(updates)} WHERE id = ?"
        cursor.execute(query, values)
        
        conn.commit()
        
        return jsonify({"message": "Profil mis à jour avec succès"}), 200
        
    except Exception as e:
        print(f"Error updating profile: {e}")
        try:
            conn.rollback()
        except:
            pass
        return jsonify({'message': 'Erreur lors de la mise à jour du profil'}), 500


@app.route('/get-system-stats', methods=['GET'])
def get_system_stats():
    """Get system statistics for admin monitoring dashboard"""
    payload = verify_token()
    if not payload:
        return jsonify({'message': 'Token invalide ou manquant'}), 401
    
    role = payload.get('role')
    
    # Only admins can see system stats
    if role != 'admin':
        return jsonify({'message': 'Accès non autorisé'}), 403
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get user statistics
        cursor.execute("SELECT COUNT(*) as total FROM users")
        total_users = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE role = 'admin'")
        total_admins = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE role = 'manager'")
        total_managers = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE role = 'employee'")
        total_employees = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE is_blocked = 1")
        blocked_users = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE approved = 1 AND role = 'employee'")
        approved_employees = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM users WHERE approved = 0 AND role = 'employee'")
        pending_employees = cursor.fetchone()['total']
        
        # Get document statistics
        cursor.execute("SELECT COUNT(*) as total FROM shared_documents")
        total_documents = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM shared_documents WHERE document_type = 'word'")
        word_documents = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM shared_documents WHERE document_type = 'image'")
        image_documents = cursor.fetchone()['total']
        
        # Get message statistics
        cursor.execute("SELECT COUNT(*) as total FROM messages")
        total_messages = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM messages WHERE encryption_type = 'aes'")
        aes_messages = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM messages WHERE encryption_type = 'rsa'")
        rsa_messages = cursor.fetchone()['total']
        
        # Get access request statistics
        cursor.execute("SELECT COUNT(*) as total FROM access_requests")
        total_access_requests = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM access_requests WHERE status = 'pending'")
        pending_requests = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM access_requests WHERE status = 'approved'")
        approved_requests = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM access_requests WHERE status = 'rejected'")
        rejected_requests = cursor.fetchone()['total']
        
        # Get recent activity (last 24 hours)
        from datetime import datetime, timedelta
        yesterday = (datetime.utcnow() - timedelta(days=1)).isoformat()
        
        cursor.execute("SELECT COUNT(*) as total FROM messages WHERE created_at >= ?", (yesterday,))
        messages_last_24h = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM shared_documents WHERE created_at >= ?", (yesterday,))
        documents_last_24h = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as total FROM access_requests WHERE requested_at >= ?", (yesterday,))
        requests_last_24h = cursor.fetchone()['total']
        
        stats = {
            'users': {
                'total': total_users,
                'admins': total_admins,
                'managers': total_managers,
                'employees': total_employees,
                'blocked': blocked_users,
                'approved_employees': approved_employees,
                'pending_employees': pending_employees
            },
            'documents': {
                'total': total_documents,
                'word': word_documents,
                'image': image_documents
            },
            'messages': {
                'total': total_messages,
                'aes': aes_messages,
                'rsa': rsa_messages
            },
            'access_requests': {
                'total': total_access_requests,
                'pending': pending_requests,
                'approved': approved_requests,
                'rejected': rejected_requests
            },
            'activity_24h': {
                'messages': messages_last_24h,
                'documents': documents_last_24h,
                'requests': requests_last_24h
            }
        }
        
        return jsonify({'stats': stats}), 200
        
    except Exception as e:
        print(f"Error getting system stats: {e}")
        return jsonify({'message': 'Erreur lors de la récupération des statistiques'}), 500


if __name__ == "__main__":
    # Ensure DB and default entries are created
    init_db()
    app.run(debug=True, load_dotenv=True)  # load_dotenv=True ensures .env is loaded
