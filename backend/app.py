from platform import node
import subprocess
import json
import requests
import tempfile
import re
import os
import time
import ast
from pathlib import Path
from fastapi import FastAPI, Body, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from collections import defaultdict
from typing import Dict, List, Tuple, Optional
from dotenv import load_dotenv
from datetime import date
from openai import OpenAI

DAILY_LLM_LIMIT = 100  # TOTAL calls per day
daily_usage = {
    "date": date.today(),
    "count": 0
}
def check_daily_limit():
    today = date.today()

    if daily_usage["date"] != today:
        daily_usage["date"] = today
        daily_usage["count"] = 0

    if daily_usage["count"] >= DAILY_LLM_LIMIT:
        raise HTTPException(
            status_code=429,
            detail="Daily AI usage limit reached. Try tomorrow."
        )

    daily_usage["count"] += 1

load_dotenv()
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

rate_limit_store = defaultdict(list)
RATE_LIMIT = 10
RATE_WINDOW = 60

def check_rate_limit(client_ip: str) -> bool:
    now = time.time()
    requests_list = rate_limit_store[client_ip]
    rate_limit_store[client_ip] = [t for t in requests_list if now - t < RATE_WINDOW]
    if len(rate_limit_store[client_ip]) >= RATE_LIMIT:
        return False
    rate_limit_store[client_ip].append(now)
    return True

MAX_CODE_LENGTH = 10000
ALLOWED_LANGUAGES = {"python", "java", "c/c++", "sql", "javascript"}
ALLOWED_SEMGREP_RULES = {"auto", "p/security-audit", "p/owasp-top-ten"}


def sanitize_input(code: str) -> str:
    if not code:
        return ""
    return ''.join(c for c in code if c == '\n' or c == '\t' or (ord(c) >= 32 and ord(c) != 127))

def validate_code_input(code: str) -> Tuple[bool, str]:
    if not code or not code.strip():
        return False, "No code provided"
    if len(code) > MAX_CODE_LENGTH:
        return False, f"Code too large (max {MAX_CODE_LENGTH} characters)"
    return True, ""

def detect_language(code: str) -> str:
    code_lower = code.lower()

    # JavaScript FIRST (must come before Python)
    if any(kw in code for kw in [
        "console.log", "function ", "=>", "const ", "let ", "var "
    ]):
        return "javascript"

    # Java
    if "public class" in code or "system.out.println" in code_lower:
        return "java"

    # Python (last)
    if any(kw in code for kw in [
        "def ", "import ", "__name__", "print("
    ]):
        return "python"

    # SQL
    if any(kw in code_lower for kw in ["select ", "insert ", "update ", "delete "]):
        return "sql"

    # Fallback
    return "python"

import platform

def get_java_format_path():
    """Get platform-specific path to Google Java Format"""
    if platform.system() == 'Windows':
        return os.path.join(os.path.expanduser('~'), 'google-java-format.jar')
    else:
        return '/usr/local/bin/google-java-format.jar'

def check_tool_installed(tool_name: str) -> bool:
    """Check if a command-line tool is installed"""
    try:
        result = subprocess.run(
            [tool_name, '--version'],
            capture_output=True,
            timeout=5
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

def universal_syntax_check(code: str, language: str) -> Dict:
    """Universal syntax checker - routes to appropriate language checker"""
    
    extensions = {
        'python': '.py',
        'javascript': '.js',
        'java': '.java',
        'c/c++': '.cpp',
        'sql': '.sql'
    }
    
    ext = extensions.get(language, '.txt')
    tmp_path = None
    
    try:
        # SQL doesn't need a file
        if language == 'sql':
            return check_sql_syntax(code)
        
        # Create temp file for other languages
        fd, tmp_path = tempfile.mkstemp(suffix=ext, text=True)
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
            tmp.write(code)
        
        # Python - Ruff
        if language == 'python':
            if not check_tool_installed('ruff'):
                return {'errors': [{'message': 'Ruff not installed'}], 'fixed_code': code, 'total_issues': 0, 'tool': 'none'}
            
            result = subprocess.run(
                ['ruff', 'check', tmp_path, '--output-format=json'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            errors = []
            if result.stdout:
                try:
                    errors = json.loads(result.stdout)
                except:
                    pass
            
            # Auto-fix
            subprocess.run(['ruff', 'check', tmp_path, '--fix', '--unsafe-fixes'], capture_output=True, timeout=10)
            
            with open(tmp_path, 'r', encoding='utf-8') as f:
                fixed_code = f.read()
            
            return {'errors': errors, 'fixed_code': fixed_code, 'total_issues': len(errors), 'tool': 'ruff'}
        
        # JavaScript - Node.js
        elif language == 'javascript':
            if not check_tool_installed('node'):
                return {'errors': [{'message': 'Node.js not installed'}], 'fixed_code': code, 'total_issues': 0, 'tool': 'none'}
            
            result = subprocess.run(['node', '--check', tmp_path], capture_output=True, text=True, timeout=10)
            
            errors = []
            if result.stderr:
                for line in result.stderr.split('\n'):
                    if 'SyntaxError' in line or 'Error' in line:
                        errors.append({'message': line.strip()})
            
            return {'errors': errors, 'fixed_code': code, 'total_issues': len(errors), 'tool': 'node'}
        
        # Java - javac
        elif language == 'java':
            if not check_tool_installed('javac'):
                return {'errors': [{'message': 'Java not installed'}], 'fixed_code': code, 'total_issues': 0, 'tool': 'none'}
            
            result = subprocess.run(['javac', '-Xlint:all', tmp_path], capture_output=True, text=True, timeout=15)
            
            errors = []
            if result.stderr:
                for line in result.stderr.split('\n'):
                    if 'error:' in line or 'warning:' in line:
                        errors.append({'message': line.strip()})
            
            # Try formatting
            jar_path = get_java_format_path()
            fixed_code = code
            if os.path.exists(jar_path):
                try:
                    subprocess.run(['java', '-jar', jar_path, '--replace', tmp_path], capture_output=True, timeout=10)
                    with open(tmp_path, 'r', encoding='utf-8') as f:
                        fixed_code = f.read()
                except:
                    pass
            
            return {'errors': errors, 'fixed_code': fixed_code, 'total_issues': len(errors), 'tool': 'javac'}
        
        # C/C++ - Not available
        elif language == 'c/c++':
            return {'errors': [{'message': 'C/C++ syntax checking not available (clang not installed)'}], 'fixed_code': code, 'total_issues': 0, 'tool': 'none'}
        
        else:
            return {'errors': [], 'fixed_code': code, 'total_issues': 0, 'tool': 'none'}
        
    except Exception as e:
        return {'errors': [{'message': f'Error: {str(e)}'}], 'fixed_code': code, 'total_issues': 0, 'tool': 'error'}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except:
                pass

def check_sql_syntax(code: str) -> Dict:
    """Basic SQL syntax validation"""
    errors = []
    
    required = {
        'SELECT': ['FROM'],
        'INSERT': ['INTO', 'VALUES'],
        'UPDATE': ['SET'],
        'DELETE': ['FROM']
    }
    
    code_upper = code.upper()
    for stmt, keywords in required.items():
        if stmt in code_upper:
            for kw in keywords:
                if kw not in code_upper:
                    errors.append({'message': f'{stmt} missing {kw}'})
    
    if code.count('(') != code.count(')'):
        errors.append({'message': 'Unmatched parentheses'})
    
    return {'errors': errors, 'fixed_code': code, 'total_issues': len(errors), 'tool': 'sql_validator'}

def format_syntax_errors(errors: List[Dict], tool: str) -> List[str]:
    """Format errors for display"""
    formatted = []
    for err in errors:
        if isinstance(err, dict):
            msg = err.get('message', 'Unknown error')
            line = err.get('line', err.get('location', {}).get('row'))
            formatted.append(f"Line {line}: {msg}" if line else msg)
        else:
            formatted.append(str(err))
    return formatted

def check_python_syntax(code: str):
    errors = []
    try:
        ast.parse(code)
    except SyntaxError as e:
        errors.append(f"Line {e.lineno}: {e.msg}")
    except Exception as e:
        errors.append(f"Parse error: {str(e)}")
    return errors

def check_js_syntax(code: str) -> List[str]:
    """
    Uses Node.js to check JavaScript syntax
    Requires: node installed
    """
    errors = []
    try:
        result = subprocess.run(
            ["node", "--check"],
            input=code,
            text=True,
            capture_output=True
        )
        if result.returncode != 0:
            errors.append(result.stderr.strip())
    except FileNotFoundError:
        errors.append("Node.js not installed")
    return errors

def check_java_syntax(code: str) -> List[str]:
    """
    Uses javac to check Java syntax
    Requires: JDK installed
    """
    errors = []
    try:
        with tempfile.NamedTemporaryFile(suffix=".java", delete=False) as f:
            f.write(code.encode())
            tmp_path = f.name

        result = subprocess.run(
            ["javac", tmp_path],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            errors.append(result.stderr.strip())

    except FileNotFoundError:
        errors.append("Java compiler (javac) not installed")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return errors


def safe_subprocess_run(cmd: list, tmp_path: str, timeout: int = 30):
    tmp_path_obj = Path(tmp_path).resolve()
    temp_dir = Path(tempfile.gettempdir()).resolve()
    if not str(tmp_path_obj).startswith(str(temp_dir)):
        raise ValueError("Invalid file path")
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8",
        errors="ignore", timeout=timeout, shell=False, cwd=temp_dir
    )

def run_flake8(code: str):
    errors, warnings = [], []
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".py", text=True)
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
            tmp.write(code)
        result = safe_subprocess_run(
            ["flake8", tmp_path, "--format=%(row)d:%(col)d: %(code)s %(text)s"], tmp_path
        )
        for line in result.stdout.splitlines():
            if line.strip():
                if any(c in line for c in ['E901', 'E902', 'E999', 'F821', 'F822', 'F831']):
                    errors.append(line.strip())
                else:
                    warnings.append(line.strip())
    except FileNotFoundError:
        warnings.append("Flake8 not installed")
    except subprocess.TimeoutExpired:
        warnings.append("Flake8 timed out")
    except Exception as e:
        warnings.append(f"Flake8 failed: {str(e)}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except:
                pass
    return errors, warnings

def run_bandit(code: str):
    findings = []
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".py", text=True)
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
            tmp.write(code)
        result = safe_subprocess_run(["bandit", "-f", "json", tmp_path], tmp_path)
        if result.stdout:
            data = json.loads(result.stdout)
            for issue in data.get("results", []):
                severity = issue.get("issue_severity", "MEDIUM")
                confidence = issue.get("issue_confidence", "MEDIUM")
                text = issue.get("issue_text", "Security issue")
                line = issue.get("line_number", "?")
                findings.append(f"Line {line}: [{severity}/{confidence}] {text}")
    except FileNotFoundError:
        findings.append("Bandit not installed")
    except Exception as e:
        findings.append(f"Bandit failed: {str(e)}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except:
                pass
    return findings

def run_semgrep(code: str, language: str = "python", rules: str = "auto"):
    if rules not in ALLOWED_SEMGREP_RULES:
        return [f"Invalid semgrep rules: {rules}"]
    findings = []
    tmp_path = None
    try:
        suffix = {"python": ".py", "java": ".java", "c/c++": ".c", "sql": ".sql", "javascript": ".js"}.get(language, ".py")
        fd, tmp_path = tempfile.mkstemp(suffix=suffix, text=True)
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
            tmp.write(code)
        result = safe_subprocess_run(
            ["semgrep", f"--config={rules}", "--json", tmp_path], tmp_path, timeout=45
        )
        if result.stdout:
            data = json.loads(result.stdout)
            for issue in data.get("results", []):
                message = issue.get("extra", {}).get("message", "Issue detected")
                line = issue.get("start", {}).get("line", "?")
                severity = issue.get("extra", {}).get("severity", "INFO")
                findings.append(f"Line {line}: [{severity}] {message}")
    except FileNotFoundError:
        findings.append("Semgrep not installed")
    except Exception as e:
        findings.append(f"Semgrep failed: {str(e)}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except:
                pass
    return findings

def detect_sql_injection(code: str):
    vulnerabilities = []
    lines = code.split('\n')
    patterns = [
        (r'execute\s*\([^)]*%[^)]*\)', "SQL injection: String formatting - use ? placeholders"),
        (r'execute\s*\([^)]*\.format\s*\(', "SQL injection: .format() - use parameterized queries"),
        (r'execute\s*\([^)]*\+[^)]*\)', "SQL injection: Concatenation - use ? placeholders"),
        (r'f["\'].*(?:SELECT|INSERT|UPDATE|DELETE).*\{[^}]+\}', "SQL injection: f-string - use ? placeholders"),
        (r'execute\s*\(\s*f["\']', "SQL injection: f-string with execute()"),
        (r'executemany\s*\([^)]*\+', "SQL injection: executemany with concatenation"),
        (r'(SELECT|INSERT|UPDATE|DELETE).*%.*from', "SQL injection: % formatting in query"),
        (r'WHERE.*\+.*=', "SQL injection: Concatenation in WHERE clause"),
        (r'cursor\.execute\([^,)]*,\s*\(.*\+', "SQL injection: Tuple with concatenation"),
        (r'query\s*=\s*f["\']', "SQL injection: f-string assignment"),
        (r'sql\s*=\s*["\'].*\+', "SQL injection: String concatenation"),
        (r'execute\([^)]*input\(', "SQL injection: Direct user input"),
        (r'execute\([^)]*request\.', "SQL injection: Flask/Django request parameter"),
        (r'\'.*\'\.format\(.*\)', "SQL injection: format() on string literal"),
        (r'executescript\s*\(', "SQL injection: executescript is vulnerable to injection"),
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        for pattern, msg in patterns:
            try:
                if re.search(pattern, line, re.IGNORECASE):
                    vulnerabilities.append(f"Line {i}: {msg}")
                    break
            except re.error:
                continue
    if 'execute' in code.lower():
        has_parameterized = bool(re.search(r'execute\s*\([^)]*[\?,]', code))
        if not has_parameterized and any('SQL injection' in v for v in vulnerabilities):
            vulnerabilities.append("SQL: Use parameterized queries - cursor.execute(query, (param1, param2))")
    return vulnerabilities

def detect_command_injection(code: str):
    vulnerabilities = []
    lines = code.split('\n')
    patterns = [
        (r'os\.system\s*\(', "Command injection CRITICAL: Never use os.system()"),
        (r'os\.popen\s*\(', "Command injection CRITICAL: os.popen() is unsafe"),
        (r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True', "Command injection CRITICAL: shell=True"),
        (r'commands\.(getoutput|getstatusoutput)', "Command injection: commands module is deprecated/unsafe"),
        (r'eval\s*\(', "Code injection CRITICAL: eval() executes arbitrary code"),
        (r'exec\s*\(', "Code injection CRITICAL: exec() executes arbitrary code"),
        (r'__import__\s*\(', "Code injection: __import__() with user input"),
        (r'compile\s*\([^)]*input', "Code injection: compile() with user input"),
        (r'execfile\s*\(', "Code injection: execfile() executes file"),
        (r'input\s*\([^)]*\)\s*\(', "Code injection: Calling result of input()"),
        (r'subprocess\..*\+.*input', "Command injection: Concatenation with input"),
        (r'os\.system\([^)]*f["\']', "Command injection: f-string with os.system()"),
        (r'Popen\([^)]*\.format', "Command injection: format() with Popen"),
        (r'os\.spawn', "Command injection: os.spawn family is dangerous"),
        (r'pty\.spawn', "Command injection: pty.spawn can be exploited"),
        (r'subprocess.*input\(.*\)', "Command injection: Direct user input to subprocess"),
        (r'Runtime\.getRuntime\(\)\.exec', "Command injection (Java): Runtime.exec()"),
        (r'ProcessBuilder.*input', "Command injection (Java): ProcessBuilder with input"),
        (r'system\s*\(', "Command injection (C): system() call"),
        (r'popen\s*\(', "Command injection (C): popen() call"),
        # JavaScript command injection
        (r'exec\s*\([^)]*\+', "Command injection (JS): exec() with concatenation"),
        (r'execSync\s*\([^)]*\+', "Command injection (JS): execSync() with concatenation"),
        (r'spawn\s*\([^)]*\+', "Command injection (JS): spawn() with concatenation"),
        (r'execFile\s*\([^)]*\+', "Command injection (JS): execFile() with concatenation"),
        # JavaScript eval
        (r'\beval\s*\(', "Code injection (JS): eval() executes arbitrary code"),
        (r'Function\s*\([^)]*\)', "Code injection (JS): new Function() constructor"),
        (r'setTimeout\s*\(["\']', "Code injection (JS): setTimeout() with string"),
        (r'setInterval\s*\(["\']', "Code injection (JS): setInterval() with string"),
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        for pattern, msg in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                vulnerabilities.append(f"Line {i}: {msg}")
                break
    if any(danger in code for danger in ['subprocess', 'os.system', 'os.popen']):
        if 'input(' in code.lower() or 'request.' in code.lower():
            vulnerabilities.append("CRITICAL: User input passed to command execution - use allowlist validation")
    return vulnerabilities

def detect_xxe_injection(code: str):
    vulnerabilities = []
    lines = code.split('\n')
    code_lower = code.lower()
    uses_defusedxml = 'defusedxml' in code
    has_xml_parsing = False
    unsafe_patterns = [
        (r'xml\.etree\.ElementTree\.fromstring', "XXE: Use defusedxml.ElementTree.fromstring()"),
        (r'xml\.etree\.ElementTree\.parse', "XXE: Use defusedxml.ElementTree.parse()"),
        (r'xml\.etree\.ElementTree\.XML', "XXE: Use defusedxml.ElementTree.XML()"),
        (r'xml\.etree\.ElementTree\.XMLParser', "XXE: Use defusedxml.ElementTree.XMLParser()"),
        (r'from\s+xml\.etree\.ElementTree\s+import', "XXE: Import defusedxml.ElementTree instead"),
        (r'from\s+xml\.etree\s+import', "XXE: Import defusedxml.ElementTree instead"),
        (r'import\s+xml\.etree', "XXE: Import defusedxml.ElementTree instead"),
        (r'\bET\s*\.\s*fromstring', "XXE: Unsafe XML parsing with alias ET"),
        (r'\bET\s*\.\s*parse', "XXE: Unsafe XML parsing with alias ET"),
        (r'\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*fromstring', "XXE: Possible unsafe XML parsing (alias)"),
        (r'\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*parse', "XXE: Possible unsafe XML parsing (alias)"),
        (r'ElementTree\s*\.\s*fromstring', "XXE: Unsafe XML parsing"),
        (r'ElementTree\s*\.\s*parse', "XXE: Unsafe XML parsing"),
        (r'xml\.dom\.minidom\.parse', "XXE: Use defusedxml.minidom"),
        (r'xml\.dom\.pulldom\.parse', "XXE: Use defusedxml.pulldom"),
        (r'xml\.sax\.parse', "XXE: Use defusedxml.sax"),
        (r'lxml\.etree', "XXE: Use defusedxml.lxml"),
        (r'xmltodict\.parse', "XXE: xmltodict is vulnerable"),
        (r'untangle\.parse', "XXE: untangle is vulnerable"),
        (r'xml\.parsers\.expat', "XXE: expat parser needs configuration"),
        (r'BeautifulSoup.*xml', "XXE: BeautifulSoup with xml parser"),
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        for pattern, msg in unsafe_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                vulnerabilities.append(f"Line {i}: {msg}")
                has_xml_parsing = True
                break
    if has_xml_parsing:
        if not any(kw in code_lower for kw in ['max_size', 'len(xml', 'max_xml']):
            vulnerabilities.append("XXE/DoS: Add input size validation")
        if 'try:' not in code or 'except' not in code:
            vulnerabilities.append("XXE: Add try/except error handling")
        if not uses_defusedxml:
            vulnerabilities.append("XXE CRITICAL: Use defusedxml library")
    return vulnerabilities

def detect_insecure_upload(code: str):
    vulnerabilities = []
    lines = code.split('\n')
    has_upload = False
    patterns = [
        (r'\.save\s*\(', "File upload detected"),
        (r'file\.filename', "File upload detected"),
        (r'request\.files', "File upload detected"),
        (r'FileStorage', "File upload detected"),
        (r'request\.FILES', "File upload detected (Django)"),
        (r'MultipartFile', "File upload detected (Spring)"),
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        for pattern, msg in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                has_upload = True
                if 'filename' in line and 'secure_filename' not in code:
                    vulnerabilities.append(f"Line {i}: Use secure_filename()")
                break
    if has_upload:
        if 'secure_filename' not in code:
            vulnerabilities.append("File upload: Use secure_filename()")
        if not any(ext in code for ext in ['ALLOWED_EXTENSIONS', '.endswith(', 'splitext']):
            vulnerabilities.append("File upload: Validate file extensions")
    return vulnerabilities

def detect_hardcoded_credentials(code: str):
    vulnerabilities = []
    lines = code.split('\n')
    patterns = [
        (r'password\s*=\s*["\'][^"\']{3,}["\']', "Hardcoded password"),
        (r'api_key\s*=\s*["\'][^"\']{15,}["\']', "Hardcoded API key"),
        (r'secret_key\s*=\s*["\'][^"\']{15,}["\']', "Hardcoded secret key"),
        (r'token\s*=\s*["\'][^"\']{20,}["\']', "Hardcoded token"),
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        for pattern, msg in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                if not any(dummy in line.lower() for dummy in ['test', 'dummy', 'example']):
                    vulnerabilities.append(f"Line {i}: {msg}")
                    break
    return vulnerabilities

def detect_path_traversal(code: str):
    vulnerabilities = []
    patterns = [
        "open.*input",
        "os.path.join.*input",
        "\\.\\./",
        "os.remove.*input"
    ]
    for pattern in patterns:
        if re.search(pattern, code, re.IGNORECASE):
            vulnerabilities.append(f"Path traversal: {pattern}")
    return vulnerabilities

def detect_open_redirect(code: str):
    vulnerabilities = []
    if 'redirect' in code.lower() and ('request.' in code or 'input(' in code):
        vulnerabilities.append("Open redirect: Validate redirect URLs")
    return vulnerabilities

def detect_xss(code: str):
    vulnerabilities = []
    patterns = ["|safe", "mark_safe", "innerHTML", "dangerouslySetInnerHTML"]
    for pattern in patterns:
        if pattern in code:
            vulnerabilities.append(f"XSS: {pattern} detected")
    return vulnerabilities

def detect_csrf(code: str):
    vulnerabilities = []
    if "methods=['POST']" in code or 'methods=["POST"]' in code:
        if 'csrf' not in code.lower():
            vulnerabilities.append("CSRF: Enable CSRF protection")
    return vulnerabilities

def detect_info_disclosure(code: str):
    vulnerabilities = []
    if 'DEBUG = True' in code or 'debug=True' in code:
        vulnerabilities.append("Info disclosure: DEBUG mode enabled")
    return vulnerabilities

def detect_idor(code: str):
    vulnerabilities = []
    if 'filter(id=' in code and 'request.' in code:
        vulnerabilities.append("IDOR: Add authorization check")
    return vulnerabilities

def detect_mass_assignment(code: str):
    vulnerabilities = []
    if '.update(**request.' in code:
        vulnerabilities.append("Mass assignment: Whitelist allowed fields")
    return vulnerabilities

def detect_jwt_issues(code: str):
    vulnerabilities = []
    if 'jwt.decode' in code and 'verify=False' in code:
        vulnerabilities.append("JWT: Signature verification disabled")
    return vulnerabilities

def detect_missing_security_headers(code: str):
    vulnerabilities = []
    if 'Flask' in code or 'flask' in code:
        if 'X-Frame-Options' not in code:
            vulnerabilities.append("Missing X-Frame-Options header")
    return vulnerabilities

def detect_insecure_deserialization(code: str):
    vulnerabilities = []
    if 'pickle.load' in code:
        vulnerabilities.append("Insecure deserialization: pickle is unsafe")
    if 'yaml.load(' in code and 'safe_load' not in code:
        vulnerabilities.append("Insecure deserialization: Use yaml.safe_load()")
    return vulnerabilities

def detect_ssrf(code: str):
    vulnerabilities = []
    if any(kw in code for kw in ['requests.', 'urllib']):
        if 'input(' in code.lower() or 'request.' in code.lower():
            vulnerabilities.append("SSRF: Validate URLs and block private IPs")
    return vulnerabilities

def detect_weak_crypto(code: str):
    vulnerabilities = []
    if 'hashlib.md5' in code:
        vulnerabilities.append("Weak crypto: MD5 is broken")
    if 'hashlib.sha1' in code:
        vulnerabilities.append("Weak crypto: SHA1 is weak")
    if 'random.randint' in code or 'random.choice' in code:
        vulnerabilities.append("Weak random: Use secrets module")
    return vulnerabilities

def detect_ldap_injection(code: str):
    vulnerabilities = []
    if 'ldap.search' in code and ('+' in code or 'f"' in code or "f'" in code):
        vulnerabilities.append("LDAP injection: Sanitize input")
    return vulnerabilities

def detect_nosql_injection(code: str):
    vulnerabilities = []
    if any(db in code.lower() for db in ['find_one', 'find(']):
        if 'input(' in code.lower():
            vulnerabilities.append("NoSQL: Validate and sanitize input")
    return vulnerabilities

def detect_javascript_vulnerabilities(code: str) -> List[str]:
    """
    BALANCED: Fast pattern detection + Optional AI for complex cases
    """
    vulnerabilities = []
    
    # PHASE 1: Fast pattern detection (instant)
    lines = code.split('\n')
    patterns = [
        (r'\.innerHTML\s*=(?!\s*["\'])', 'XSS: Dynamic innerHTML assignment'),
        (r'\beval\s*\(', 'Code injection: eval()'),
        (r'Function\s*\(', 'Code injection: Function()'),
        (r'["\'][^"\']*SELECT.*FROM.*["\'].*\+', 'SQL injection'),
        (r'Math\.random\s*\(', 'Weak random'),
        (r'(password|api_key|secret|token)\s*=\s*["\'][^"\']{3,}["\']', 'Hardcoded credential'),
        (r'exec\s*\([^)]*\+', 'Command injection'),
        (r'\.\./', 'Path traversal'),
        (r'fetch\s*\([^)]*request\.', 'SSRF'),
    ]
    
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            continue
        for pattern, message in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                vulnerabilities.append(f"Line {i}: {message}")
                break
    
    # PHASE 2: AI only if patterns found critical issues
    critical_keywords = ['eval', 'exec', 'innerHTML', 'password']
    has_critical = any(kw in code.lower() for kw in critical_keywords)
    
    if has_critical and len(code) < 1000:  # Only for small code
        prompt = f"""Quick scan for security issues:
{code[:500]}

List critical issues only, one per line, format: "Line X: Issue"
Max 5 issues."""

        try:
            result = call_gpt4(prompt, temperature=0.3)
            if result["success"]:
                response = result["response"].strip()
                ai_issues = [line for line in response.split('\n') if 'Line' in line]
                vulnerabilities.extend(ai_issues[:5])
        except:
            pass  # Fail gracefully
    
    return vulnerabilities

def detect_universal_code_smells(code: str, language: str) -> List[str]:
    """
    UNIVERSAL vulnerability detection across ALL languages
    Uses semantic understanding instead of rigid patterns
    """
    
    smells = []
    
    # Universal security principles (language-agnostic)
    prompt = f"""You are a security auditor. Analyze this {language} code for security issues.

UNIVERSAL SECURITY PRINCIPLES TO CHECK:
1. Never trust user input
2. Never hardcode secrets
3. Never concatenate into queries/commands
4. Always validate and sanitize
5. Use cryptographically secure functions
6. Apply least privilege
7. Fail securely

Find violations of these principles in ANY form (syntax doesn't matter).

Return JSON:
[
  {{"principle": "hardcoded secrets", "location": "line 5", "evidence": "password = 'admin123'"}},
  ...
]

CODE ({language}):
{code[:1500]}"""

    try:
        result = call_gpt4(prompt, temperature=0.3)
        
        if result["success"]:
            response = result["response"].strip()
            
            json_match = re.search(r'\[.*\]', response, re.DOTALL)
            if json_match:
                issues = json.loads(json_match.group(0))
                
                for issue in issues:
                    principle = issue.get('principle', 'security')
                    location = issue.get('location', 'unknown')
                    evidence = issue.get('evidence', '')
                    
                    smells.append(f"{location}: Violation of '{principle}' - {evidence[:50]}")
    
    except Exception as e:
        pass  # Fail gracefully
    
    return smells

def comprehensive_security_scan(code: str, language: str) -> Dict:
    all_vulnerabilities = []
    all_vulnerabilities.extend(detect_sql_injection(code))
    all_vulnerabilities.extend(detect_command_injection(code))
    all_vulnerabilities.extend(detect_xxe_injection(code))
    all_vulnerabilities.extend(detect_insecure_deserialization(code))
    all_vulnerabilities.extend(detect_ssrf(code))
    all_vulnerabilities.extend(detect_xss(code))
    all_vulnerabilities.extend(detect_csrf(code))
    all_vulnerabilities.extend(detect_idor(code))
    all_vulnerabilities.extend(detect_weak_crypto(code))
    all_vulnerabilities.extend(detect_hardcoded_credentials(code))
    all_vulnerabilities.extend(detect_jwt_issues(code))
    all_vulnerabilities.extend(detect_insecure_upload(code))
    all_vulnerabilities.extend(detect_path_traversal(code))
    all_vulnerabilities.extend(detect_ldap_injection(code))
    all_vulnerabilities.extend(detect_nosql_injection(code))
    all_vulnerabilities.extend(detect_mass_assignment(code))
    all_vulnerabilities.extend(detect_open_redirect(code))
    all_vulnerabilities.extend(detect_info_disclosure(code))
    all_vulnerabilities.extend(detect_missing_security_headers(code))

    # Language-specific semantic analysis
    if language == "javascript":
        all_vulnerabilities.extend(detect_javascript_vulnerabilities(code))
    
    # Universal semantic detection (works for ALL languages)
    all_vulnerabilities.extend(detect_universal_code_smells(code, language))

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for vuln in all_vulnerabilities:
        vuln_lower = vuln.lower()
        if 'critical' in vuln_lower or 'exec' in vuln_lower or 'eval' in vuln_lower:
            severity_counts["critical"] += 1
        elif 'injection' in vuln_lower or 'xxe' in vuln_lower:
            severity_counts["high"] += 1
        elif 'weak' in vuln_lower or 'hardcoded' in vuln_lower:
            severity_counts["medium"] += 1
        else:
            severity_counts["low"] += 1
    
    return {
        "vulnerabilities": all_vulnerabilities,
        "severity_counts": severity_counts,
        "total_issues": len(all_vulnerabilities),
        "risk_score": min(sum(severity_counts[s] * w for s, w in zip(
            ["critical", "high", "medium", "low"], [40, 25, 10, 5]
        )), 100)
    }

def call_gpt4(prompt: str, temperature=0.2):
    check_daily_limit()
    try:
        response = client.chat.completions.create(
            model="gpt-4-turbo",
            messages=[
                {
                    "role": "system",
                    "content": "You are a security code fixer. Output code only, be concise."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=temperature,
            max_tokens=1000,  # Reduced from 1500 but still enough
            timeout=45  # Add timeout to prevent hanging
        )

        return {
            "success": True,
            "response": response.choices[0].message.content
        }

    except Exception as e:
        print(f"[GPT-4 Error]: {str(e)}")
        return {
            "success": False,
            "error": str(e)
        }

def fix_syntax_with_gpt(code: str, language: str) -> str:
    prompt = f"""
You are a STRICT {language.upper()} compiler.

RULES:
- Fix ONLY {language} syntax errors
- DO NOT change language
- DO NOT convert to Python
- DO NOT change quotes
- DO NOT add comments
- Output ONLY valid {language} code

CODE:
{code}
"""
    if language != "python":
        raise RuntimeError("fix_syntax_with_gpt called for non-Python code")
    
    result = call_gpt4(prompt, temperature=0)

    if result["success"]:
        return result["response"].strip()

    return code

def fix_js_syntax_with_gpt(code: str) -> str:
    """
    ADAPTIVE JavaScript syntax fixer
    Works with ANY syntax error pattern - doesn't hardcode specific fixes
    """
    
    # Pre-analyze code to understand structure
    has_functions = 'function' in code or '=>' in code
    has_classes = 'class' in code
    has_async = 'async' in code or 'await' in code
    has_jsx = '<' in code and '>' in code and ('React' in code or 'render' in code)
    
    context_hints = []
    if has_functions: context_hints.append("contains functions")
    if has_classes: context_hints.append("contains classes")
    if has_async: context_hints.append("contains async/await")
    if has_jsx: context_hints.append("may contain JSX")
    
    context = ", ".join(context_hints) if context_hints else "standard JavaScript"
    
    prompt = f"""You are a JavaScript parser. Fix ALL syntax errors while preserving code intent.

CODE CONTEXT: This appears to be {context}

SYNTAX ERROR TYPES (not exhaustive - fix ANY error you find):
- Unclosed delimiters: (), {{}}, [], "", '', ``
- Missing semicolons in ASI-unsafe positions
- Invalid token sequences
- Malformed arrow functions
- Incomplete expressions
- Dangling operators

CRITICAL RULES:
1. Output MUST be parseable by Node.js
2. Preserve ALL functionality and logic
3. Keep variable names unchanged
4. Maintain code structure
5. NO explanations, NO markdown
6. If multiple valid fixes exist, choose the most conservative

STRATEGY:
- First pass: Match delimiters (parens, braces, brackets)
- Second pass: Fix broken expressions
- Third pass: Verify control flow (if/for/while)
- Output only when confident it's valid

CODE WITH SYNTAX ERRORS:
{code}

FIXED CODE:"""

    result = call_gpt4(prompt, temperature=0.25)
    
    if result["success"]:
        fixed = result["response"].strip()
        
        # Clean any markdown wrapping
        fixed = re.sub(r'^```[a-zA-Z]*\s*\n', '', fixed)
        fixed = re.sub(r'\n```\s*$', '', fixed)
        
        # Basic validation - ensure we got actual code back
        if len(fixed) >= len(code) * 0.5:  # At least 50% of original length
            return fixed
    
    # Fallback: Try simple bracket matching
    return attempt_basic_bracket_fix(code)

def attempt_basic_bracket_fix(code: str) -> str:
    """
    Fallback: Simple bracket/paren matching when AI fails
    Not syntax-specific - just balances delimiters
    """
    stack = []
    delimiter_pairs = {'(': ')', '[': ']', '{': '}', '"': '"', "'": "'", '`': '`'}
    
    # Count unmatched delimiters
    in_string = None
    for char in code:
        if char in ['"', "'", '`']:
            if in_string == char:
                in_string = None
            elif not in_string:
                in_string = char
        elif not in_string:
            if char in delimiter_pairs:
                stack.append(char)
            elif char in delimiter_pairs.values():
                if stack and delimiter_pairs.get(stack[-1]) == char:
                    stack.pop()
    
    # Add missing closing delimiters
    result = code
    for delimiter in reversed(stack):
        if delimiter in delimiter_pairs:
            result += delimiter_pairs[delimiter]
    
    return result

def fix_java_syntax_with_gpt(code: str) -> str:
    prompt = f"""
Fix ONLY Java SYNTAX errors.
Do NOT change logic.
Do NOT add features.
Do NOT explain.

Return ONLY valid Java code.

CODE:
{code}
"""
    result = call_gpt4(prompt, temperature=0.0)
    return result["response"] if result["success"] else code

def fix_javascript_security(code: str, vulnerabilities: List[str]) -> Tuple[str, List[str]]:
    """
    OPTIMIZED: Fast + Flexible JavaScript security fixer
    - Works with ANY syntax pattern (adaptive)
    - Uses intelligent prompt optimization (fast)
    - Only calls GPT-4 when needed
    """
    fixes = []
    
    # PHASE 1: Quick pre-analysis (instant, no AI)
    issue_categories = {
        'credentials': False,
        'injection': False,
        'crypto': False,
        'dangerous_funcs': False
    }
    
    code_lower = code.lower()
    
    # Categorize issues (semantic understanding, not rigid patterns)
    for vuln in vulnerabilities:
        vuln_lower = vuln.lower()
        if any(kw in vuln_lower for kw in ['password', 'api_key', 'secret', 'token', 'credential']):
            issue_categories['credentials'] = True
        if any(kw in vuln_lower for kw in ['injection', 'sql', 'command', 'xss']):
            issue_categories['injection'] = True
        if any(kw in vuln_lower for kw in ['crypto', 'hash', 'md5', 'random']):
            issue_categories['crypto'] = True
        if any(kw in vuln_lower for kw in ['eval', 'exec', 'function()']):
            issue_categories['dangerous_funcs'] = True
    
    # Count how many categories have issues
    issue_count = sum(issue_categories.values())
    
    # PHASE 2: Smart prompt building (adaptive to code complexity)
    if issue_count == 0:
        return code, []  # No issues, skip AI
    
    # Build FOCUSED prompt based on detected issues only
    security_rules = []
    
    if issue_categories['credentials']:
        security_rules.append("Replace hardcoded credentials with process.env.VARIABLE_NAME")
    
    if issue_categories['injection']:
        security_rules.append("Fix injection: Use parameterized queries, block concatenation in SQL/commands")
    
    if issue_categories['crypto']:
        security_rules.append("Upgrade crypto: MD5/SHA1 → SHA256, Math.random → crypto.randomBytes")
    
    if issue_categories['dangerous_funcs']:
        security_rules.append("Remove dangerous functions: eval(), Function(), setTimeout(string)")
    
    # OPTIMIZED PROMPT: Short, focused, adaptive
    prompt = f"""Fix JavaScript security issues. Preserve all functionality.

DETECTED ISSUES ({issue_count} categories):
{chr(10).join(f"- {v}" for v in vulnerabilities[:8])}

SECURITY RULES:
{chr(10).join(f"{i+1}. {rule}" for i, rule in enumerate(security_rules))}

CRITICAL:
- Output ONLY valid JavaScript code
- NO markdown, NO explanations
- Fix ANY syntax pattern that violates security rules
- Adapt to the code style (don't change quotes, spacing, etc.)
- If you can't fix safely, add: // SECURITY: [issue] - manual review needed

CODE ({len(code)} chars):
{code[:1500]}"""  # Limit but reasonable
    
    # PHASE 3: Call GPT-4 with optimized settings
    result = call_gpt4(prompt, temperature=0.25)  # Slightly higher temp for creativity
    
    if not result["success"]:
        return code, ["GPT-4 call failed - using original code"]
    
    fixed_code = result["response"].strip()
    
    # PHASE 4: Clean response
    # Remove markdown (flexible regex - matches any language tag)
    fixed_code = re.sub(r'^```[a-zA-Z]*\s*\n', '', fixed_code)
    fixed_code = re.sub(r'\n```\s*$', '', fixed_code)
    fixed_code = fixed_code.strip()
    
    # PHASE 5: Semantic verification (what changed?)
    # This is flexible - checks MEANING, not exact patterns
    
    def semantic_check(pattern_name, indicators_new, indicators_old):
        """Check if semantic change happened (flexible)"""
        has_new = any(ind in fixed_code for ind in indicators_new)
        had_old = any(ind in code for ind in indicators_old)
        return has_new and not (had_old and has_new)  # Changed from old to new
    
    # Check credentials fix (flexible - any env variable pattern)
    if semantic_check('env_vars', 
                     ['process.env', 'process.ENV', 'env.get', 'getenv'],
                     ['process.env']):  # Wasn't there before
        fixes.append("Migrated credentials to environment variables")
    
    # Check dangerous function removal (flexible - any dangerous pattern)
    dangerous_patterns = ['eval(', 'Function(', 'setTimeout(', 'setInterval(']
    for pattern in dangerous_patterns:
        if pattern in code and pattern not in fixed_code:
            fixes.append(f"Removed dangerous function: {pattern}")
    
    # Check XSS fixes (flexible - any safe DOM method)
    if any(safe in fixed_code for safe in ['textContent', 'setAttribute', 'sanitize']) and 'innerHTML' in code:
        fixes.append("Fixed XSS vulnerability")
    
    # Check crypto upgrades (flexible - any strong hash)
    if any(strong in fixed_code for strong in ['sha256', 'sha-256', 'SHA256', 'randomBytes']) and \
       any(weak in code.lower() for weak in ['md5', 'sha1', 'math.random']):
        fixes.append("Upgraded cryptographic functions")
    
    # Check parameterization (flexible - any safe SQL pattern)
    if any(param in fixed_code for param in ['?', '$1', 'prepare', 'parameterized']) and \
       ('+' in code and 'query' in code.lower()):
        fixes.append("Applied parameterized queries")
    
    # PHASE 6: Quality validation
    # Ensure we got valid code back (flexible validation)
    if len(fixed_code) < len(code) * 0.3:  # Too short - something went wrong
        return code, ["Fix resulted in invalid output - using original"]
    
    if len(fixed_code) < 50:  # Too small to be real code
        return code, ["Fix resulted in incomplete code - using original"]
    
    # Success!
    if not fixes:
        fixes.append("Applied security hardening")  # Generic message if we can't detect specifics
    
    return fixed_code, fixes

# COMPLETE FIX - Java Import Detection
# Replace the add_missing_java_imports function in your app.py with this

def add_missing_java_imports(code: str) -> str:
    """
    COMPREHENSIVE Java import detector - Works with ANY syntax pattern
    Detects imports needed from:
    - throws clauses
    - catch blocks  
    - variable declarations
    - method calls
    - Any mention of the type
    """
    imports_needed = set()
    
    # EXPANDED: Comprehensive type-to-import mapping
    import_map = {
        # I/O
        'IOException': 'java.io.IOException',
        'FileInputStream': 'java.io.FileInputStream',
        'FileOutputStream': 'java.io.FileOutputStream',
        'FileReader': 'java.io.FileReader',
        'FileWriter': 'java.io.FileWriter',
        'BufferedReader': 'java.io.BufferedReader',
        'BufferedWriter': 'java.io.BufferedWriter',
        'ObjectInputStream': 'java.io.ObjectInputStream',
        'ObjectOutputStream': 'java.io.ObjectOutputStream',
        'File': 'java.io.File',
        'InputStream': 'java.io.InputStream',
        'OutputStream': 'java.io.OutputStream',
        
        # Exceptions (java.lang is auto-imported, but be explicit for clarity)
        'ClassNotFoundException': 'java.lang.ClassNotFoundException',
        'Exception': None,  # Don't import java.lang.Exception (auto-imported)
        'RuntimeException': None,  # Don't import (auto-imported)
        
        # SQL
        'PreparedStatement': 'java.sql.PreparedStatement',
        'Statement': 'java.sql.Statement',
        'Connection': 'java.sql.Connection',
        'DriverManager': 'java.sql.DriverManager',
        'ResultSet': 'java.sql.ResultSet',
        'SQLException': 'java.sql.SQLException',
        
        # Security/Crypto
        'MessageDigest': 'java.security.MessageDigest',
        'NoSuchAlgorithmException': 'java.security.NoSuchAlgorithmException',
        'SecureRandom': 'java.security.SecureRandom',
        
        # Network
        'URL': 'java.net.URL',
        'URLConnection': 'java.net.URLConnection',
        'MalformedURLException': 'java.net.MalformedURLException',
        
        # Utilities
        'ArrayList': 'java.util.ArrayList',
        'HashMap': 'java.util.HashMap',
        'List': 'java.util.List',
        'Map': 'java.util.Map',
        'Scanner': 'java.util.Scanner',
    }
    
    # PHASE 1: Detect types mentioned in code (flexible regex)
    for type_name, import_path in import_map.items():
        if import_path is None:  # Skip auto-imported types
            continue
        
        # Check if already imported
        if f'import {import_path}' in code:
            continue
        
        # Check if wildcard import exists
        package = '.'.join(import_path.split('.')[:-1])
        if f'import {package}.*' in code:
            continue
        
        # FLEXIBLE DETECTION: Find type in various contexts
        # Pattern 1: throws ClassName
        if re.search(rf'\bthrows\s+.*?\b{type_name}\b', code):
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in throws clause")
            continue
        
        # Pattern 2: catch (ClassName e)
        if re.search(rf'\bcatch\s*\(\s*{type_name}\b', code):
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in catch block")
            continue
        
        # Pattern 3: ClassName varName
        if re.search(rf'\b{type_name}\s+\w+', code):
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in variable declaration")
            continue
        
        # Pattern 4: new ClassName(
        if re.search(rf'\bnew\s+{type_name}\s*\(', code):
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in constructor call")
            continue
        
        # Pattern 5: ClassName.method(
        if re.search(rf'\b{type_name}\.\w+\s*\(', code):
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in static method call")
            continue
        
        # Pattern 6: Just mentioned anywhere (last resort)
        if f'{type_name}' in code:
            imports_needed.add(import_path)
            print(f"[IMPORT DETECT] {type_name} found in code")
    
    # PHASE 2: If no imports detected, return original
    if not imports_needed:
        print("[JAVA IMPORTS] No imports needed")
        return code
    
    print(f"[JAVA IMPORTS] Adding {len(imports_needed)} imports:")
    for imp in sorted(imports_needed):
        print(f"  - {imp}")
    
    # PHASE 3: Build import statements
    import_statements = '\n'.join(f'import {imp};' for imp in sorted(imports_needed))
    
    # PHASE 4: Find insertion point (ROBUST)
    lines = code.split('\n')
    insert_index = 0
    
    # Skip empty lines and comments at start
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped and not stripped.startswith('//') and not stripped.startswith('/*'):
            insert_index = i
            break
    
    # If package declaration exists, insert after it
    if insert_index < len(lines) and lines[insert_index].strip().startswith('package '):
        insert_index += 1
        # Skip any blank lines after package
        while insert_index < len(lines) and not lines[insert_index].strip():
            insert_index += 1
    
    # Skip existing imports (don't duplicate)
    while insert_index < len(lines) and lines[insert_index].strip().startswith('import '):
        insert_index += 1
    
    # Skip blank lines after existing imports
    while insert_index < len(lines) and not lines[insert_index].strip():
        insert_index += 1
    
    # PHASE 5: Insert imports
    lines.insert(insert_index, import_statements)
    if insert_index + 1 < len(lines) and lines[insert_index + 1].strip():
        lines.insert(insert_index + 1, '')  # Add blank line if next line has content
    
    result = '\n'.join(lines)
    
    # VERIFICATION
    print("[JAVA IMPORTS] Verifying imports were added...")
    for imp in imports_needed:
        if f'import {imp}' in result:
            print(f"  ✓ {imp}")
        else:
            print(f"  ✗ FAILED: {imp}")
    
    return result

def verify_java_imports(code: str) -> str:
    """
    NUCLEAR OPTION: If imports are missing, forcefully add them at the top
    """
    lines = code.split('\n')
    
    # Check if IOException is used but not imported
    has_ioexception = 'IOException' in code
    has_import_ioexception = 'import java.io.IOException' in code
    
    if has_ioexception and not has_import_ioexception:
        print("[IMPORT FIX] IOException used but not imported - forcing import")
        
        # Find where to insert (after package, before class)
        insert_idx = 0
        for i, line in enumerate(lines):
            if line.strip().startswith('public class') or line.strip().startswith('class '):
                insert_idx = i
                break
        
        # Force insert
        lines.insert(insert_idx, 'import java.io.IOException;')
        lines.insert(insert_idx + 1, '')
        
        return '\n'.join(lines)
    
    return code

# COMPLETE FIX - Make GPT-4 Include Imports in Java Code
# Find your fix_java_security() function (around line 2000) and replace the prompt with this:

def fix_java_security(code: str, vulnerabilities: List[str]) -> Tuple[str, List[str]]:
    """
    IMPROVED VERSION - Ensures complete, compilable output
    """
    
    fixes = []
    
    # PHASE 1: Categorize issues
    issue_categories = {
        'credentials': False,
        'injection': False,
        'command_injection': False,
        'path_traversal': False
    }
    
    for vuln in vulnerabilities:
        vuln_lower = vuln.lower()
        if any(kw in vuln_lower for kw in ['password', 'credential', 'db_user', 'db_pass']):
            issue_categories['credentials'] = True
        if 'sql injection' in vuln_lower:
            issue_categories['injection'] = True
        if 'command injection' in vuln_lower:
            issue_categories['command_injection'] = True
        if 'path traversal' in vuln_lower:
            issue_categories['path_traversal'] = True
    
    issue_count = sum(issue_categories.values())
    
    print(f"[JAVA FIXER] Issue count: {issue_count}")
    print(f"[JAVA FIXER] Categories: {issue_categories}")
    
    if issue_count == 0:
        print("[JAVA FIXER] ⚠️ No issues - returning original")
        return code, []
    
    # PHASE 2: Build comprehensive prompt
    prompt = f"""Fix ALL Java security issues. Output COMPLETE, COMPILABLE code.

ISSUES TO FIX:
{chr(10).join(f"- {v}" for v in vulnerabilities[:8])}

MANDATORY FIXES:
1. Hardcoded credentials → System.getenv("VARIABLE_NAME")
2. SQL injection → PreparedStatement with ? placeholders
3. Command injection → REMOVE Runtime.exec() OR validate input strictly
4. Path traversal → Validate filename (no ../ allowed)

CRITICAL RULES:
✅ Add ALL required imports at the top
✅ Add throws IOException, SQLException, ClassNotFoundException to main()
✅ Keep ALL variable declarations (Scanner, Connection, etc.)
✅ Close all resources (Scanner, Connection, ResultSet)
✅ Output COMPLETE working code
❌ NO markdown, NO explanations, NO "..."

CODE TO FIX:
{code[:1500]}

COMPLETE FIXED CODE WITH IMPORTS:"""
    
    print(f"\n{'='*60}")
    print("[JAVA FIXER] Calling GPT-4...")
    print(f"{'='*60}\n")
    
    result = call_gpt4(prompt, temperature=0.0)
    
    if not result["success"]:
        print("[JAVA FIXER] ❌ GPT-4 failed!")
        return code, ["GPT-4 call failed"]
    
    fixed_code = result["response"].strip()
    
    # Clean markdown
    fixed_code = re.sub(r'^```[a-zA-Z]*\s*\n', '', fixed_code)
    fixed_code = re.sub(r'\n```\s*$', '', fixed_code)
    fixed_code = fixed_code.strip()
    
    print(f"\n{'='*60}")
    print("[JAVA FIXER] GPT-4 Response (first 800 chars):")
    print(f"{'='*60}")
    print(fixed_code[:800])
    print(f"{'='*60}\n")
    
    # ======================================================================
    # CRITICAL: Detect and add missing imports
    # ======================================================================
    
    has_imports = 'import java.' in fixed_code
    
    if not has_imports:
        print("[JAVA FIXER] ⚠️ No imports found! Adding them...")
        
        required_imports = []
        
        # Check for each type mentioned in code
        import_patterns = {
            r'\bIOException\b': 'import java.io.IOException;',
            r'\bClassNotFoundException\b': 'import java.lang.ClassNotFoundException;',
            r'\bFileInputStream\b': 'import java.io.FileInputStream;',
            r'\bFileOutputStream\b': 'import java.io.FileOutputStream;',
            r'\bFileReader\b': 'import java.io.FileReader;',
            r'\bBufferedReader\b': 'import java.io.BufferedReader;',
            r'\bFile\b': 'import java.io.File;',
            r'\bPreparedStatement\b': 'import java.sql.PreparedStatement;',
            r'\bStatement\b': 'import java.sql.Statement;',
            r'\bConnection\b': 'import java.sql.Connection;',
            r'\bDriverManager\b': 'import java.sql.DriverManager;',
            r'\bResultSet\b': 'import java.sql.ResultSet;',
            r'\bSQLException\b': 'import java.sql.SQLException;',
            r'\bScanner\b': 'import java.util.Scanner;',
        }
        
        for pattern, import_stmt in import_patterns.items():
            if re.search(pattern, fixed_code):
                if import_stmt not in required_imports:
                    required_imports.append(import_stmt)
                    print(f"[JAVA FIXER] ✓ Found: {import_stmt.split()[-1][:-1]}")
        
        if required_imports:
            import_block = '\n'.join(sorted(required_imports)) + '\n\n'
            fixed_code = import_block + fixed_code
            
            print(f"[JAVA FIXER] ✅ Added {len(required_imports)} imports")
            fixes.append(f"Added {len(required_imports)} required imports")
        else:
            print("[JAVA FIXER] ⚠️ No types found - code might be incomplete")
    else:
        print("[JAVA FIXER] ✅ Imports already present")
        fixes.append("Code already has imports")
    
    # ======================================================================
    # VALIDATION: Check if code is complete
    # ======================================================================
    
    completeness_checks = {
        'has_class': r'public\s+class\s+\w+',
        'has_main': r'public\s+static\s+void\s+main',
        'has_closing_braces': True,  # Check balanced braces
    }
    
    if not re.search(completeness_checks['has_class'], fixed_code):
        print("[JAVA FIXER] ⚠️ Missing class declaration!")
        fixes.append("WARNING: Code may be incomplete (no class found)")
    
    if not re.search(completeness_checks['has_main'], fixed_code):
        print("[JAVA FIXER] ⚠️ Missing main method!")
        fixes.append("WARNING: Code may be incomplete (no main found)")
    
    # Count braces
    open_braces = fixed_code.count('{')
    close_braces = fixed_code.count('}')
    if open_braces != close_braces:
        print(f"[JAVA FIXER] ⚠️ Unbalanced braces! {{ {open_braces} vs }} {close_braces}")
        fixes.append("WARNING: Code has unbalanced braces")
    
    # Track security fixes
    if 'System.getenv' in fixed_code and 'System.getenv' not in code:
        fixes.append("Migrated credentials to environment variables")
    
    if 'PreparedStatement' in fixed_code and 'PreparedStatement' not in code:
        fixes.append("Fixed SQL injection with PreparedStatement")
    
    if 'Runtime.exec' not in fixed_code and 'Runtime.exec' in code:
        fixes.append("Removed command injection vulnerability")
    
    if not fixes:
        fixes.append("Applied security hardening")
    
    print(f"\n{'='*60}")
    print("[JAVA FIXER] FINAL OUTPUT (first 1000 chars):")
    print(f"{'='*60}")
    print(fixed_code[:1000])
    print(f"{'='*60}\n")
    
    print(f"[JAVA FIXER] Fixes applied: {len(fixes)}")
    for fix in fixes:
        print(f"  ✓ {fix}")
    
    return fixed_code, fixes

def extract_code_and_explanation(raw_response: str) -> Tuple[str, str]:
    explanation = ""
    fixed_code = ""
    
    # Try parsing as JSON first
    try:
        parsed = json.loads(raw_response)
        if isinstance(parsed, dict):
            return (str(parsed.get("explanation", ""))[:2000], str(parsed.get("fixed_code", ""))[:8000])
    except:
        pass
    
    # Extract explanation
    exp_match = re.search(r'"explanation"\s*:\s*"([^"]+)"', raw_response)
    if exp_match:
        explanation = exp_match.group(1)
    
    # Try multiple code extraction patterns
    code_patterns = [
        r'```python\n(.*?)```',
        r'```\n(.*?)```',
        r'"fixed_code"\s*:\s*"((?:[^"\\]|\\.)*)"',
        r'```[a-z]*\n(.*?)```',  # Any language block
    ]
    
    for pattern in code_patterns:
        match = re.search(pattern, raw_response, re.DOTALL)
        if match:
            fixed_code = match.group(1).strip()
            if len(fixed_code) > 30:  # Minimum viable code length
                break
    
    # Unescape if needed
    if '\\n' in fixed_code:
        fixed_code = fixed_code.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
    
    return explanation[:2000] or "No explanation provided", fixed_code[:8000]

class UniversalSecurityFixer(ast.NodeTransformer):
    """
    COMPLETE FIXED VERSION - All 4 fixes included
    """
    
    def __init__(self):
        self.fixes_applied = []
        self.needs_os_import = False
        self.needs_secrets_import = False
        self.needs_defusedxml = False
        self.sql_variables = set()
        self.user_input_vars = set()
        self.manual_review = []
    
    def _is_credential_variable(self, var_name: str) -> bool:
        credential_patterns = {
            'password', 'passwd', 'pwd', 'pass',
            'api_key', 'apikey', 'api_token',
            'secret', 'secret_key', 'secretkey',
            'token', 'auth_token', 'access_token',
            'private_key', 'privatekey',
            'encryption_key', 'encryptionkey',
            'db_password', 'database_password',
            'aws_secret', 'aws_key',
            'jwt_secret', 'session_secret'
        }
        return any(pattern in var_name for pattern in credential_patterns)
    
    def _is_hardcoded_string(self, node) -> bool:
        try:
            if isinstance(node, ast.Constant):
                if isinstance(node.value, str) and len(node.value) > 2:
                    return True
            
            if hasattr(ast, 'Str') and isinstance(node, ast.Str):
                if hasattr(node, 's') and isinstance(node.s, str) and len(node.s) > 2:
                    return True
            
            if isinstance(node, ast.JoinedStr):
                has_vars = any(isinstance(v, ast.FormattedValue) for v in node.values)
                if not has_vars:
                    total_length = 0
                    for val in node.values:
                        if isinstance(val, ast.Constant) and isinstance(val.value, str):
                            total_length += len(val.value)
                        elif hasattr(ast, 'Str') and isinstance(val, ast.Str):
                            total_length += len(getattr(val, 's', ''))
                    if total_length > 2:
                        return True
        except Exception as e:
            print(f"[AST] Warning in _is_hardcoded_string: {e}")
            return False
        return False
    
    def _looks_like_sql_query(self, node) -> bool:
        try:
            sql_keywords = {'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER'}
            
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(kw in node.value.upper() for kw in sql_keywords):
                    return True
            
            if hasattr(ast, 'Str') and isinstance(node, ast.Str):
                if hasattr(node, 's') and any(kw in node.s.upper() for kw in sql_keywords):
                    return True
            
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                    if any(kw in node.left.value.upper() for kw in sql_keywords):
                        return True
            
            if isinstance(node, ast.JoinedStr):
                for val in node.values:
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        if any(kw in val.value.upper() for kw in sql_keywords):
                            return True
        except Exception as e:
            print(f"[AST] Warning in _looks_like_sql_query: {e}")
        return False
    
    def _is_user_input(self, node) -> bool:
        try:
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "input":
                    return True
                
                if isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        if node.func.value.id in {"request", "requests"}:
                            return True
        except Exception as e:
            print(f"[AST] Warning in _is_user_input: {e}")
        return False
    
    def visit_Assign(self, node):
        try:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id.lower()
                    
                    if self._is_credential_variable(var_name):
                        if self._is_hardcoded_string(node.value):
                            self.needs_os_import = True
                            self.fixes_applied.append(f"Replaced hardcoded {target.id}")
                            
                            return ast.Assign(
                                targets=node.targets,
                                value=ast.Call(
                                    func=ast.Attribute(
                                        value=ast.Name(id="os", ctx=ast.Load()),
                                        attr="getenv",
                                        ctx=ast.Load()
                                    ),
                                    args=[
                                        ast.Constant(value=target.id.upper()),
                                        ast.Constant(value="")
                                    ],
                                    keywords=[]
                                ),
                                lineno=node.lineno
                            )
                    
                    if self._looks_like_sql_query(node.value):
                        self.sql_variables.add(target.id)
                    
                    if self._is_user_input(node.value):
                        self.user_input_vars.add(target.id)
        
        except Exception as e:
            print(f"[AST] Warning: Error processing assignment: {e}")
        
        return self.generic_visit(node)
    
    def visit_Call(self, node):
        """Detects and fixes dangerous function calls"""
    
        # os.system(), os.popen()
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.func.attr in {"system", "popen"}:
                    self.fixes_applied.append(f"Removed os.{node.func.attr}()")
                    return ast.Pass()
    
        # subprocess with shell=True - COMPLETE FIX!
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                if node.func.attr in {"run", "call", "Popen"}:
                    for i, kw in enumerate(node.keywords):
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fixes_applied.append("Removed shell=True")
                            node.keywords.pop(i)
                            node.keywords.append(ast.keyword(arg="shell", value=ast.Constant(value=False)))
                            break
                    return node  # Only returns for actual subprocess calls
    
        # eval(), exec()
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            self.fixes_applied.append(f"Removed {node.func.id}()")
            return ast.Constant(value=None)
    
        # hashlib.md5() → sha256
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                if node.func.attr in {"md5", "sha1"}:
                    self.fixes_applied.append(f"Replaced {node.func.attr} with SHA256")
                    node.func.attr = "sha256"
                    return node
    
        # random.randint() → secrets
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "random":
                if node.func.attr == "randint" and len(node.args) == 2:
                    self.needs_secrets_import = True
                    self.fixes_applied.append("Replaced random with secrets")
                    a, b = node.args[0], node.args[1]
                    return ast.BinOp(
                        left=ast.Call(
                            func=ast.Attribute(
                                value=ast.Name(id="secrets", ctx=ast.Load()),
                                attr="randbelow",
                                ctx=ast.Load()
                            ),
                            args=[
                                ast.BinOp(
                                    left=ast.BinOp(left=b, op=ast.Sub(), right=a),
                                    op=ast.Add(),
                                    right=ast.Constant(1)
                                )
                            ],
                            keywords=[]
                        ),
                        op=ast.Add(),
                        right=a
                    )
    
        # pickle.load() - THE FIX!
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                if node.func.attr in {"load", "loads"}:
                    self.fixes_applied.append("Blocked unsafe pickle")
                    return ast.Raise(
                        exc=ast.Call(
                            func=ast.Name(id="RuntimeError", ctx=ast.Load()),
                            args=[ast.Constant("Unsafe deserialization blocked")],
                            keywords=[]
                        ),
                        cause=None
                    )
    
        # requests.get() - THE FIX!
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "requests":
                if node.func.attr in {"get", "post", "put", "delete"}:
                    self.fixes_applied.append("Blocked SSRF (requests)")
                    return ast.Raise(
                        exc=ast.Call(
                            func=ast.Name(id="RuntimeError", ctx=ast.Load()),
                            args=[ast.Constant("External HTTP requests blocked (SSRF protection)")],
                            keywords=[]
                        ),
                        cause=None
                    )
    
        return self.generic_visit(node)
    
    # FIX 3: Path traversal detection
    def visit_With(self, node):
        """Detect path traversal in with open() statements"""
        try:
            if node.items and isinstance(node.items[0].context_expr, ast.Call):
                call = node.items[0].context_expr
            
                if isinstance(call.func, ast.Name) and call.func.id == "open":
                    if call.args:
                        filename_arg = call.args[0]
                    
                    # Check for '../' in BinOp (string concatenation)
                        if isinstance(filename_arg, ast.BinOp):
                            if isinstance(filename_arg.left, ast.Constant):
                                if isinstance(filename_arg.left.value, str) and '../' in filename_arg.left.value:
                                    self.manual_review.append(
                                        f"Line {node.lineno}: Path traversal risk - contains '../'"
                                    )
                                    self.fixes_applied.append("Flagged path traversal")
    
        except Exception as e:
            print(f"[AST] Warning in visit_With: {e}")
    
        return self.generic_visit(node)
    
    # FIX 4: Better SQL detection
    def visit_Expr(self, node):
        try:
            if isinstance(node.value, ast.Call):
                call = node.value
                
                if isinstance(call.func, ast.Attribute):
                    if call.func.attr == "execute":
                        if call.args:
                            query_arg = call.args[0]
                            
                            if isinstance(query_arg, ast.JoinedStr):
                                for val in query_arg.values:
                                    if isinstance(val, ast.Constant):
                                        if isinstance(val.value, str):
                                            sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE']
                                            if any(kw in val.value.upper() for kw in sql_keywords):
                                                self.manual_review.append(
                                                    f"Line {node.lineno}: SQL injection risk (f-string)"
                                                )
                                                break
                            
                            if isinstance(query_arg, ast.BinOp) and isinstance(query_arg.op, ast.Add):
                                self.manual_review.append(
                                    f"Line {node.lineno}: SQL injection risk (concatenation)"
                                )
        
        except Exception as e:
            print(f"[AST] Warning in visit_Expr: {e}")
        
        return self.generic_visit(node)
    
    def visit_Import(self, node):
        for alias in node.names:
            if "xml.etree" in alias.name:
                self.needs_defusedxml = True
                self.fixes_applied.append("Replaced unsafe XML with defusedxml")
                return ast.ImportFrom(
                    module="defusedxml",
                    names=[ast.alias(name="ElementTree", asname=alias.asname)],
                    level=0
                )
        return node
    
    def visit_ImportFrom(self, node):
        if node.module and "xml.etree" in node.module:
            self.needs_defusedxml = True
            self.fixes_applied.append("Replaced unsafe XML with defusedxml")
            node.module = "defusedxml"
        return node

def universal_post_process(
    fixed_code: str,
    original_code: str,
    fixes_applied: List[str],
    manual_review: List[str],
    language: str
) -> str:
    """
    FIXED VERSION - Actually fixes SQL injection
    """
    code = fixed_code
    if language != "python":
        return fixed_code
    extra_fixes = []
    
    
    # -------------------------
    # PHASE 1: Track function parameters
    # -------------------------
    lines = code.split('\n')
    function_params = {}  # Maps line numbers to parameter names
    
    for idx, line in enumerate(lines):
        # Match: def function_name(param):
        param_match = re.search(r'def\s+\w+\((\w+)\)', line)
        if param_match:
            param_name = param_match.group(1)
            # Store parameter for next 20 lines
            for offset in range(1, 21):
                function_params[idx + offset] = param_name
    
    # -------------------------
    # PHASE 2: Fix SQL injection
    # -------------------------
    new_lines = []
    i = 0
    
    while i < len(lines):
        line = lines[i]
        indent = len(line) - len(line.lstrip())
        spaces = ' ' * indent

        if 'raise RuntimeError' in line:
            new_lines.append(line)
            i += 1
            continue
        
        # Pattern A: query = "SELECT..." + var
        match = re.search(
            r'(\w+)\s*=\s*["\'](.*(SELECT|INSERT|UPDATE|DELETE).*?)\s*["\']\s*\+\s*(\w+)',
            line,
            re.IGNORECASE
        )
        if match:
            var_name, query_part, _, param = match.groups()
            extra_fixes.append("Fixed SQL injection (concatenation)")
            new_lines.append(f'{spaces}# FIXED: SQL injection')
            new_lines.append(f'{spaces}{var_name} = "{query_part.strip()} ?"')
            new_lines.append(f'{spaces}# Use: cursor.execute({var_name}, ({param},))')
            i += 1
            continue
        
        # Pattern B: cursor.execute(f"SELECT... {var}")
        match_fstring = re.search(
            r'cursor\.execute\(f["\'](.*(SELECT|INSERT|UPDATE|DELETE).*?)\{(\w+)\}.*?["\']\)',
            line,
            re.IGNORECASE
        )
        if match_fstring:
            query_part = match_fstring.group(1)
            param = match_fstring.group(3)
            extra_fixes.append("Fixed SQL injection (f-string)")
            new_lines.append(f'{spaces}# FIXED: SQL injection (f-string)')
            new_lines.append(f'{spaces}query = "{query_part} ?"')
            new_lines.append(f'{spaces}cursor.execute(query, ({param},))')  # ← Fixed: added comma!
            i += 1
            continue
        
        # Pattern C: cursor.execute("SELECT..." + var)
        match_execute = re.search(
            r'cursor\.execute\(["\'](.*(SELECT|INSERT|UPDATE|DELETE).*?)["\']\s*\+\s*(\w+)\)',
            line,
            re.IGNORECASE
        )
        if match_execute:
            query_part = match_execute.group(1)
            param = match_execute.group(3)
            extra_fixes.append("Fixed SQL injection (execute concat)")
            new_lines.append(f'{spaces}# FIXED: SQL injection')
            new_lines.append(f'{spaces}query = "{query_part} ?"')
            new_lines.append(f'{spaces}cursor.execute(query, ({param},))')  # ← Fixed: added comma!
            i += 1
            continue
        
        # -------------------------
        # Pattern D: cursor.execute(query) - FIXED VERSION!
        # -------------------------
        if 'cursor.execute(query)' in line and 'cursor.execute(query,' not in line:
            # Check if previous line has parameterized query
            has_parameterized_query = False
            
            if len(new_lines) > 0:
                for check_line in new_lines[-3:]:  # Check last 3 lines
                    if '= ?' in check_line or '= "' in check_line and '?' in check_line:
                        has_parameterized_query = True
                        break
            
            if has_parameterized_query:
                # Get parameter name from function signature
                param_name = function_params.get(i)
                
                if param_name:
                    # FIX IT!
                    new_lines.append(f'{spaces}cursor.execute(query, ({param_name},))')  # ← Fixed: added comma!
                    extra_fixes.append("Fixed SQL parameter passing")
                    i += 1
                    continue
        
        # No match - keep original line
        new_lines.append(line)
        i += 1
    
    code = '\n'.join(new_lines)
    
    # -------------------------
    # ADD REQUIRED IMPORTS
    # -------------------------
    imports_to_add = []
    
    if 'secrets.' in code and 'import secrets' not in code:
        imports_to_add.append('import secrets')
        extra_fixes.append("Added secrets import")
    
    if 'os.getenv' in code and 'import os' not in code:
        imports_to_add.append('import os')
        extra_fixes.append("Added os import")
    
    if imports_to_add:
        code = '\n'.join(imports_to_add) + '\n' + code
    
    # -------------------------
    # SUMMARY HEADER (no duplicates)
    # -------------------------
    all_fixes = fixes_applied + extra_fixes
    
    # Remove duplicates while preserving order
    seen = set()
    unique_fixes = []
    for fix in all_fixes:
        if fix not in seen:
            seen.add(fix)
            unique_fixes.append(fix)
    
    if unique_fixes or manual_review:
        summary = "# ═══════════════════════════════════════════════════════════\n"
        summary += "# CodeGuard Security Fixes Applied\n"
        summary += "# ═══════════════════════════════════════════════════════════\n"
        
        if unique_fixes:
            summary += "\n# ✅ AUTO-FIXED:\n"
            for idx, fix in enumerate(unique_fixes[:20], 1):
                summary += f"# {idx}. {fix}\n"
        
        if manual_review:
            summary += "\n# ⚠️ MANUAL REVIEW REQUIRED:\n"
            for issue in manual_review[:10]:
                summary += f"# - {issue}\n"
        
        summary += "\n# ═══════════════════════════════════════════════════════════\n\n"
        code = summary + code
    
    return code

def fix_sql_injection_with_regex(code: str) -> Tuple[str, List[str]]:
    fixes = []
    lines = code.split("\n")
    new_lines = []

    for line in lines:
        # SELECT ... + variable
        m = re.search(
            r'(query\s*=\s*["\']SELECT .* WHERE .*?=)\s*\+\s*(\w+)',
            line,
            re.I
        )
        if m:
            var = m.group(2)
            new_lines.append("# FIXED: SQL Injection")
            new_lines.append(
                f'{m.group(1)} ?"\n# cursor.execute(query, ({var},))'
            )
            fixes.append("Converted SQL string concatenation to parameterized query")
        else:
            new_lines.append(line)

    return "\n".join(new_lines), fixes



def fix_code_with_universal_ast(code: str, language: str) -> Tuple[str, List[str], List[str], bool]:
    """
    Universal AST-based code fixer.
    Returns: (fixed_code, fixes_applied, manual_review, success)
    """

    # HARD SAFETY LOCK
    if language != "python":
        raise RuntimeError("AST fixer called for non-Python code")

    try:
        tree = ast.parse(code)
        fixer = UniversalSecurityFixer()
        fixed_tree = fixer.visit(tree)
        ast.fix_missing_locations(fixed_tree)
        fixed_code = ast.unparse(fixed_tree)
        
        # Post-processing
        fixed_code = universal_post_process(
            fixed_code,
            code,
            fixer.fixes_applied,
            fixer.manual_review,
            language
        )

        # DEBUG
        print("=" * 80)
        print("[DEBUG] AFTER universal_post_process:")
        print(fixed_code)
        print("=" * 80)
        
        return fixed_code, fixer.fixes_applied, fixer.manual_review, True
        
    except Exception as e:
        print(f"[AST] Failed: {e}")
        return code, [], [], False



def fix_code_with_regex(code: str) -> Tuple[str, List[str]]:
    """
    Enhanced fallback regex-based fixer with SQL injection support
    """
    fixed_code = code
    fixes = []
    
    # Fix 1: Hardcoded passwords
    if re.search(r'password\s*=\s*["\']([^"\']+)["\']', fixed_code):
        fixed_code = re.sub(
            r'password\s*=\s*["\']([^"\']+)["\']',
            'password = os.getenv("PASSWORD", "")',
            fixed_code
        )
        fixes.append("Replaced hardcoded password")
    
    # Fix 2: Hardcoded API keys
    patterns = [
        (r'api_key\s*=\s*["\']([^"\']+)["\']', 'API_KEY', 'API key'),
        (r'apikey\s*=\s*["\']([^"\']+)["\']', 'APIKEY', 'API key'),
        (r'secret\s*=\s*["\']([^"\']+)["\']', 'SECRET', 'secret'),
        (r'token\s*=\s*["\']([^"\']+)["\']', 'TOKEN', 'token'),
    ]
    
    for pattern, env_name, display_name in patterns:
        if re.search(pattern, fixed_code, re.IGNORECASE):
            fixed_code = re.sub(
                pattern,
                f'{env_name.lower()} = os.getenv("{env_name}", "")',
                fixed_code,
                flags=re.IGNORECASE
            )
            fixes.append(f"Replaced hardcoded {display_name}")
    
    # Fix 3: os.system
    if 'os.system(' in fixed_code:
        fixed_code = re.sub(
            r'os\.system\([^)]+\)',
            '# SECURITY: os.system() removed',
            fixed_code
        )
        fixes.append("Removed os.system()")
    
    # Fix 4: eval
    if 'eval(' in fixed_code:
        fixed_code = re.sub(
            r'eval\([^)]+\)',
            '# SECURITY: eval() removed',
            fixed_code
        )
        fixes.append("Removed eval()")
    
    # Fix 5: exec
    if 'exec(' in fixed_code:
        fixed_code = re.sub(
            r'exec\([^)]+\)',
            '# SECURITY: exec() removed',
            fixed_code
        )
        fixes.append("Removed exec()")
    
    # Fix 6: SQL Injection (NEW!)
    fixed_code, sql_fixes = fix_sql_injection_with_regex(fixed_code)
    fixes.extend(sql_fixes)
    
    # Add import if needed
    if 'os.getenv' in fixed_code and 'import os' not in fixed_code:
        fixed_code = 'import os\n' + fixed_code
    
    return fixed_code, fixes


def normalize_imports(code: str) -> str:
    """Move imports to top - SAFE VERSION"""
    try:
        # First, check if code has raise statements we need to protect
        if 'raise RuntimeError' in code:
            # Don't normalize if we have runtime errors (they might get broken)
            return code
        
        tree = ast.parse(code)
    except SyntaxError:
        return code

    imports, rest = [], []
    for n in tree.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            imports.append(n)
        else:
            rest.append(n)

    # Only normalize if we actually have imports to move
    if not imports:
        return code
    
    tree.body = imports + rest
    try:
        return ast.unparse(tree)
    except Exception:
        # If unparsing fails, return original
        return code

def hybrid_analyze_and_fix(code: str, language: str, vulnerabilities: List[str]) -> Dict:
    """
    HYBRID APPROACH:
    1. Use AST to fix common patterns (instant, reliable)
    2. Use GPT-4 to explain complex issues
    """
    
    results = {
    "pipeline": "hybrid-ast-gpt4",
    "models_used": ["AST-Transformer"],
    "explanations": {},
    "fixed_code": "",
    "auto_fixes": [],
    "manual_review_needed": [],
    "validation": {},
    "confidence_score": 0,
    "processing_time": {
        "ast_fixer": 0,
        "gpt4_explainer": 0
    }
    }


    results["models_used"].append("gpt-4_explainer")
    manual_review = []
    ast_fixes = []

    # STEP 0: FIX SYNTAX ERRORS FIRST (ALL LANGUAGES)
    syntax_errors = []

    if language == "python":
        syntax_errors = check_python_syntax(code)
    elif language == "javascript":
        syntax_errors = check_js_syntax(code)
    elif language == "java":
        syntax_errors = check_java_syntax(code)

    # STEP 0: FIX SYNTAX ERRORS FIRST (ALL LANGUAGES)
    syntax_errors = []

    if language == "python":
        syntax_errors = check_python_syntax(code)
    elif language == "javascript":
        syntax_errors = check_js_syntax(code)
    elif language == "java":
        syntax_errors = check_java_syntax(code)

    if syntax_errors:
        if language == "python":
            fixed_code = fix_syntax_with_gpt(code, language)
            if check_python_syntax(fixed_code):
                manual_review.append("Python syntax could not be fixed automatically")
                fixed_code = code
            else:
                ast_fixes.append("Fixed Python syntax errors")

        elif language == "javascript":
            fixed_code = fix_js_syntax_with_gpt(code)
            
            if check_js_syntax(fixed_code):
                # Syntax still broken - use original but continue to security scan
                manual_review.append("JavaScript syntax could not be fixed - continuing with security scan")
                fixed_code = code
            else:
                ast_fixes.append("Fixed JavaScript syntax errors")
            
            # DO NOT RETURN HERE - Continue to security scanning!

        elif language == "java":
            fixed_code = fix_java_syntax_with_gpt(code)
            if check_java_syntax(fixed_code):
                manual_review.append("Java syntax could not be fixed automatically")
                fixed_code = code
            else:
                ast_fixes.append("Fixed Java syntax errors")
    else:
        fixed_code = code
        ast_fixes = []

    # Continue to STEP 1: Security scanning (removed early returns)

    start = time.time()

    if language == "python":
        fixed_code, ast_fixes2, manual_review2, ast_success = fix_code_with_universal_ast(
            fixed_code,
            language
        )

        ast_fixes.extend(ast_fixes2)
        manual_review.extend(manual_review2)

        if not ast_success:
        # Fallback to regex if AST fails (syntax errors)
            fixed_code, ast_fixes2 = fix_code_with_regex(fixed_code)
            ast_fixes.extend(ast_fixes2)
            results["models_used"].append("gpt-4_explainer")
    elif language == "javascript":
        results["models_used"].append("gpt-4_security_fixer")
        fixed_code, js_fixes = fix_javascript_security(fixed_code, vulnerabilities)
        ast_fixes.extend(js_fixes)
    
    elif language == "java":
        results["models_used"].append("gpt-4_security_fixer")
        fixed_code, java_fixes = fix_java_security(fixed_code, vulnerabilities)
        ast_fixes.extend(java_fixes)
    
    results["processing_time"]["ast_fixer"] = round(time.time() - start, 3)
    results["auto_fixes"] = ast_fixes

    if language == "python":
        fixed_code = universal_post_process(
            fixed_code,
            code,
            ast_fixes,
            manual_review,
            language
        )


 #Normalize imports ONLY for Python
    if language == "python":
        fixed_code = normalize_imports(fixed_code)

    results["fixed_code"] = fixed_code


    complex_patterns = [
        'sql injection',
        'xxe',
        'ssrf',
        'deserialization',
        'race condition',
        'business logic'
    ]

    
    complex_issues = [v for v in vulnerabilities if any(pattern in v.lower() for pattern in complex_patterns)]
    
    # STEP 3: Use Claude ONLY for explanation and complex cases
    if complex_issues or len(ast_fixes) == 0:
        results["models_used"].append("gpt-4_explainer")
        
        start = time.time()
        
        # Simpler prompt - just ask for explanation
        explanation_prompt = f"""Analyze these security issues in the code:

ISSUES DETECTED:
{chr(10).join(f"- {v}" for v in vulnerabilities[:10])}

FIXES ALREADY APPLIED:
{chr(10).join(f"✓ {f}" for f in ast_fixes) if ast_fixes else "None yet"}

YOUR TASK:
1. Explain the MOST CRITICAL remaining issues
2. Suggest how to fix complex issues (SQL injection, authentication, etc.)
3. Keep it brief and actionable

Return JSON: {{"critical_issues": "...", "recommendations": "...", "severity": "high/medium/low"}}"""

        explain_result = call_gpt4(
            prompt=explanation_prompt,
            temperature=0.1
)
        results["processing_time"]["gpt-4_explainer"] = round(time.time() - start, 3)
        
        if explain_result["success"]:
            # Parse explanation
            try:
                response_text = explain_result["response"]
                
                # Try to extract JSON
                json_match = re.search(r'\{[^}]*"critical_issues"[^}]*\}', response_text, re.DOTALL)
                if json_match:
                    explanation_data = json.loads(json_match.group(0))
                    results["explanations"]["gpt4"] = explanation_data.get("critical_issues", "")
                    results["manual_review_needed"] = explanation_data.get("recommendations", "").split('\n')
                else:
                    results["explanations"]["gpt4"] = response_text[:500]
            except:
                results["explanations"]["gpt4"] = explain_result["response"][:500]
        else:
            results["explanations"]["gpt4"] = "Could not generate explanation"
    
    # STEP 4: Build final explanation
    if ast_fixes:
        auto_fix_summary = f"Automatically fixed {len(ast_fixes)} issues: " + "; ".join(ast_fixes[:3])
    else:
        auto_fix_summary = "No automatic fixes applied"
    
    if complex_issues:
        manual_summary = f" | {len(complex_issues)} complex issues need manual review"
    else:
        manual_summary = ""
    
    results["explanations"]["summary"] = auto_fix_summary + manual_summary
    
    # STEP 5: Calculate confidence
    if len(ast_fixes) > 0:
        results["confidence_score"] = 90  # High confidence in AST fixes
    elif len(complex_issues) > 0:
        results["confidence_score"] = 60  # Medium - needs manual review
    else:
        results["confidence_score"] = 50  # Low - no fixes applied
    
    results["validation"] = {
        "auto_fixed": len(ast_fixes),
        "manual_review": len(complex_issues),
        "confidence": results["confidence_score"]
    }
    
    return results

def multi_llm_analyze(code: str, language: str, vulnerabilities: List[str]) -> Dict:
    results = {
        "pipeline": "sequential",
        "models_used": [],
        "explanations": {},
        "fixed_code": "",
        "validation": {},
        "confidence_score": 0,
        "processing_time": {}
    }
    safe_code = code[:3000]
    vuln_summary = "\n".join(f"- {v}" for v in vulnerabilities[:15])
    
        # FIXER PROMPT (TRANSFORMER-ONLY, NO ANALYSIS)
    fix_prompt = f"""
You are a SECURE CODE TRANSFORMER.

Your ONLY task:
- Rewrite the given code into a secure version
- REMOVE dangerous functions
- REPLACE insecure patterns
- DO NOT explain anything
- DO NOT include comments about vulnerabilities
- DO NOT return original code

STRICT RULES:
- Output ONLY valid Python code
- No markdown
- No explanations
- No JSON
- No comments like "# insecure"

CODE:
{safe_code}

SECURITY TRANSFORMATION RULES:
- Replace hardcoded secrets with os.getenv()
- REMOVE os.system, eval, exec completely
- If functionality cannot be preserved, safely disable it
- Replace SQL string concatenation with parameterized queries
"""
    start = time.time()
    fix_result = call_gpt4(
        prompt=fix_prompt,
        temperature=0.2
    )

    results["processing_time"]["fixer"] = round(time.time() - start, 2)
    
    if fix_result["success"]:
        results["models_used"].append("gpt-4-turbo")
        raw_response = fix_result["response"]
        
        print(f"[DEBUG] Raw AI response (first 500 chars): {raw_response[:500]}")
        
        fixed_code = raw_response.strip()
        explanation = "Security transformations applied"

        
        # Check for problematic patterns that should be removed
        bad_patterns_still_present = []
        if 'os.system(' in fixed_code:
            bad_patterns_still_present.append('os.system() still present')
        if 'eval(' in fixed_code:
            bad_patterns_still_present.append('eval() still present')
        if re.search(r'password\s*=\s*["\'][^"\']+["\']', fixed_code):
            if 'getenv' not in fixed_code and 'environ' not in fixed_code:
                bad_patterns_still_present.append('hardcoded password still present')
        
        if bad_patterns_still_present or fixed_code.strip() == safe_code.strip():
            print(f"[WARNING] Code not properly fixed! Issues: {bad_patterns_still_present}")
            print(f"[WARNING] Attempting manual fix...")
            
            # MANUAL FIX - If AI fails, do it ourselves
            fixed_code = safe_code
            
            # Fix 1: Replace hardcoded passwords
            fixed_code = re.sub(
                r'password\s*=\s*["\']([^"\']+)["\']',
                'password = os.getenv("PASSWORD", "")',
                fixed_code
            )
            fixed_code = re.sub(
                r'api_key\s*=\s*["\']([^"\']+)["\']',
                'api_key = os.getenv("API_KEY", "")',
                fixed_code
            )
            
            # Fix 2: Remove os.system
            fixed_code = re.sub(
                r'os\.system\([^)]+\)',
                '# os.system() removed - security risk',
                fixed_code
            )
            
            # Fix 3: Remove eval
            fixed_code = re.sub(
                r'eval\([^)]+\)',
                '# eval() removed - security risk',
                fixed_code
            )
            
            # Fix 4: Fix SQL injection
            fixed_code = re.sub(
                r'query\s*=\s*["\']SELECT \* FROM \w+ WHERE \w+ = ["\'] \+ (\w+)',
                r'# Use parameterized query instead:\\n# cursor.execute("SELECT * FROM table WHERE id = ?", (\1,))',
                fixed_code
            )
            
            # Add import if needed
            if 'os.getenv' in fixed_code and 'import os' not in fixed_code:
                fixed_code = 'import os\n' + fixed_code
            
            explanation = "Applied security fixes: replaced hardcoded credentials with environment variables, removed dangerous functions (os.system, eval), and indicated SQL injection fix needed."
        
        results["explanations"]["fixer"] = explanation
        results["fixed_code"] = fixed_code if len(fixed_code) > 20 else code
        
    else:
        error_detail = fix_result.get('error', 'Unknown error')
        results["explanations"]["fixer"] = f"Model error: {error_detail}"
        results["fixed_code"] = code
        print(f"[ERROR] Bedrock call failed - {error_detail}")
    
    validate_prompt = f"""Analyze if security issues were fixed:

ORIGINAL CODE:
{safe_code}

FIXED CODE:
{results['fixed_code'][:3000]}

Check these specific things:
1. Does fixed code still contain: password = "admin123"? (Should be: password = os.getenv(...))
2. Does fixed code still contain: os.system(? (Should be removed or replaced)
3. Does fixed code still contain: eval(? (Should be removed)
4. Are SQL queries parameterized?

Return JSON: {{"issues_fixed": true/false, "confidence": 0-100}}"""
    
    start = time.time()
    validate_result = call_gpt4(
        prompt=validate_prompt,
        temperature=0.2
    )

    results["processing_time"]["validator"] = round(time.time() - start, 2)
    
    if validate_result["success"]:
        results["models_used"].append("gpt-4-turbo")
        try:
            val_text = validate_result["response"]
            issues_fixed = bool(re.search(r'"issues_fixed"\s*:\s*true', val_text, re.I))
            conf_match = re.search(r'"confidence"\s*:\s*(\d+)', val_text)
            confidence = int(conf_match.group(1)) if conf_match else 60
            results["validation"] = {"issues_fixed": issues_fixed, "confidence": confidence}
            results["confidence_score"] = confidence if issues_fixed else max(confidence - 50, 25)
        except Exception as e:
            print(f"[ERROR] Validation parse error: {e}")
            results["validation"] = {"error": "Parse error"}
            results["confidence_score"] = 50
    else:
        results["validation"] = {"error": validate_result["error"]}
        results["confidence_score"] = 50
    
    print(f"[MULTI-LLM] Analysis complete. Confidence: {results['confidence_score']}%")
    return results

def single_llm_analyze(code: str, language: str, vulnerabilities: List[str]) -> Dict:
    
    
    safe_code = code[:3000]
    vuln_summary = "\n".join(f"- {v}" for v in vulnerabilities[:10])
    
    prompt = f"""Fix security vulnerabilities in this {language} code.

CODE:
```{language}
{safe_code}
```

VULNERABILITIES:
{vuln_summary}

Return JSON: {{"explanation": "what was fixed", "fixed_code": "corrected code"}}"""
    
    result = call_gpt4(
        prompt=prompt,
        temperature=0.2
    )


    if result["success"]:
        explanation, fixed_code = extract_code_and_explanation(result["response"])
        return {
            "explanation": explanation,
            "fixed_code": fixed_code if len(fixed_code) > 20 else code,
            "model_used": "model=gpt-4-turbo"
        }
    return {"explanation": f"Error: {result['error']}", "fixed_code": code, "model_used": "model=gpt-4-turbo"}

@app.options("/scan")
async def scan_options():
    return {"status": "ok"}

@app.post("/scan")
async def scan_code(request: Request, payload: dict = Body(...)):
    client_ip = request.client.host
    if not check_rate_limit(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    
    code = payload.get("code", "")
    mode = payload.get("mode", "full")
    provider = "openai"
    use_multi_llm = payload.get("multi_llm", False)
    
    valid, error_msg = validate_code_input(code)
    if not valid:
        raise HTTPException(status_code=400, detail=error_msg)
    
    code = sanitize_input(code)
    
    language = detect_language(code)
    if language not in ALLOWED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language: {language}")
    
    scan_results = comprehensive_security_scan(code, language)
    
    # ============================================================================
    # NEW: Universal syntax checking for all languages
    # ============================================================================
    syntax_result = universal_syntax_check(code, language)
    syntax_errors = format_syntax_errors(syntax_result['errors'], syntax_result['tool'])
    
    # Python-specific tools (only run if Python)
    flake8_errors, flake8_warnings = [], []
    bandit_findings = []
    semgrep_findings = []
    
    if language == "python":
        flake8_errors, flake8_warnings = run_flake8(code)
        bandit_findings = run_bandit(code)
        semgrep_findings = run_semgrep(code, "python")
    
    all_issues = scan_results["vulnerabilities"] + syntax_errors + flake8_errors
    
    if use_multi_llm:
        code_for_ai = syntax_result.get("fixed_code") or code

        ai_result = hybrid_analyze_and_fix(
            code_for_ai,
            language,
            all_issues
        )


        if language == "python" and ai_result.get("fixed_code"):
            ai_result["fixed_code"] = normalize_imports(ai_result["fixed_code"])

        return {
            "language": language,
            "mode": "multi-llm",
            "provider": provider,
            "scan_results": {
                "vulnerabilities": scan_results["vulnerabilities"][:20],
                "severity_counts": scan_results["severity_counts"],
                "total_issues": scan_results["total_issues"],
                "risk_score": scan_results["risk_score"]
            },
            # NEW: Enhanced syntax_check section
            "syntax_check": {
                "errors": syntax_errors[:20],
                "total_issues": syntax_result['total_issues'],
                "tool_used": syntax_result['tool'],
                "fixed_code": syntax_result.get('fixed_code') if syntax_result['total_issues'] == 0 else None,
                "supported": syntax_result['tool'] != 'none'
            },
            "static_analysis": {
                "flake8_errors": flake8_errors[:10],
                "flake8_warnings": flake8_warnings[:10],
                "bandit": bandit_findings[:10],
                "semgrep": semgrep_findings[:10]
            },
            "ai_analysis": ai_result,
            "explanation": ai_result.get("explanations", {}).get("fixer", "Analysis complete"),  # ← FIXED
            "fixed_code": ai_result.get("fixed_code", code),  # ← ADDED SAFETY
            "confidence_score": ai_result.get("confidence_score", 0),  # ← ADDED SAFETY
            "models_used": ai_result.get("models_used", []),  # ← ADDED SAFETY
            "processing_time": ai_result.get("processing_time", {})  # ← ADDED SAFETY
        }
        
    else:
        ai_result = single_llm_analyze(
            code,
            language,
            all_issues,
        )
        return {
            "language": language,
            "mode": mode,
            "provider": provider,
            "model": "gpt-4-turbo",
            "scan_results": {
                "vulnerabilities": scan_results["vulnerabilities"][:20],
                "severity_counts": scan_results["severity_counts"],
                "total_issues": scan_results["total_issues"],
                "risk_score": scan_results["risk_score"]
            },
            # NEW: Enhanced syntax_check section
            "syntax_check": {
                "errors": syntax_errors[:20],
                "total_issues": syntax_result['total_issues'],
                "tool_used": syntax_result['tool'],
                "fixed_code": syntax_result.get('fixed_code') if syntax_result['total_issues'] == 0 else None,
                "supported": syntax_result['tool'] != 'none'
            },
            "static_analysis": {
                "flake8_errors": flake8_errors[:10],
                "flake8_warnings": flake8_warnings[:10],
                "bandit": bandit_findings[:10],
                "semgrep": semgrep_findings[:10]
            },
            "explanation": ai_result.get("explanation", "Analysis complete"),  # ← FIXED
            "fixed_code": ai_result.get("fixed_code", code)  # ← FIXED
        }

@app.post("/api/analyze")
async def analyze_code(
    request: Request,
    code: str = Body(...),
    language: Optional[str] = Body(None),
    use_llm: bool = Body(True),
    semgrep_rules: str = Body("auto")
):
    client_ip = request.client.host
    if not check_rate_limit(client_ip):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    
    code = sanitize_input(code)
    is_valid, error_msg = validate_code_input(code)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error_msg)
    
    if not language:
        language = detect_language(code)
    
    if language not in ALLOWED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language: {language}")
    
    response = {
        "language": language,
        "syntax_errors": [],
        "static_analysis": {"flake8": {"errors": [], "warnings": []}, "bandit": [], "semgrep": []},
        "security_scan": {},
        "llm_analysis": None
    }
    
    if language == "python":
        response["syntax_errors"] = check_python_syntax(code)
        flake8_errors, flake8_warnings = run_flake8(code)
        response["static_analysis"]["flake8"] = {"errors": flake8_errors, "warnings": flake8_warnings}
        response["static_analysis"]["bandit"] = run_bandit(code)
    
    if semgrep_rules in ALLOWED_SEMGREP_RULES:
        response["static_analysis"]["semgrep"] = run_semgrep(code, language, semgrep_rules)
    
    scan_results = comprehensive_security_scan(code, language)
    response["security_scan"] = scan_results
    
    if use_llm and scan_results["total_issues"] > 0:
        fix_result = multi_llm_analyze(code, language, scan_results["vulnerabilities"])
        if fix_result and "fixed_code" in fix_result:
            response["llm_analysis"] = {
                "explanation": fix_result["explanations"].get("fixer", "Fixes applied"),
                "fixed_code": fix_result["fixed_code"],
                "confidence_score": fix_result["confidence_score"],
                "models_used": fix_result["models_used"]
            }
        else:
            response["llm_analysis"] = {"error": "Failed to generate fix"}
    
    return response

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "provider": "openai",
        "model": "gpt-4-turbo"
    }

@app.get("/models")
async def check_models():
    return {
        "provider": "openai",
        "models": {
            "fixer": "gpt-4-turbo",
            "validator": "gpt-4-turbo"
        },
        "billing": "token-based",
        "idle_cost": 0
    }

@app.get("/")
async def root():
    return {
        "name": "CodeGuard Security Scanner",
        "version": "3.0",
        "description": "Security vulnerability detection with AI-powered fixes",
        "installed_models": {
                "fixer": "gpt-4-turbo",
                "validator": "gpt-4-turbo"
        },
        "endpoints": {
            "POST /scan": "Main scanning endpoint (use multi_llm: true)",
            "POST /api/analyze": "Alternative analysis endpoint",
            "GET /health": "Health check",
            "GET /models": "List available models"
        }
    }

@app.get("/test-gpt4")
async def test_gpt4():
    result = call_gpt4("Say: GPT-4 is working")
    return result

@app.get("/tools-status")
async def tools_status():
    """Check which syntax tools are installed"""
    tools = {
        'ruff': check_tool_installed('ruff'),
        'node': check_tool_installed('node'),
        'eslint': check_tool_installed('eslint'),
        'javac': check_tool_installed('javac'),
        'java_formatter': os.path.exists(get_java_format_path()),
        'clang': False  # Not installed
    }
    
    supported = []
    if tools['ruff']: supported.append('Python')
    if tools['node']: supported.append('JavaScript')
    if tools['javac']: supported.append('Java')
    supported.append('SQL')  # Basic support
    
    return {
        "installed_tools": tools,
        "supported_languages": supported,
        "total_languages": len(supported)
    }

@app.post("/scan-batch")
async def scan_batch(request: Request, payload: dict = Body(...)):
    """Scan multiple files at once"""
    files = payload.get("files", [])  # List of {filename, code} objects
    results = []
    
    for file_data in files[:50]:  # Limit to 50 files per batch
        code = file_data.get("code", "")
        filename = file_data.get("filename", "unknown")
        
        # Reuse existing scan logic
        result = await scan_code(request, {"code": code, "multi_llm": True})
        results.append({
            "filename": filename,
            "result": result
        })
    
    return {"results": results, "total": len(results)}

if __name__ == "__main__":
    import uvicorn
    print("=" * 80)
    print("CodeGuard Security Scanner v3.0")
    print("=" * 80)
    print("\nYOUR INSTALLED MODELS:")
    print("  fixer: gpt-4-turbo")
    print("  Explainer: gpt-4-turbo")
    print("  validator: gpt-4-turbo")
    print("\nSupported Languages: python, java, c/c++, sql, javascript")
    print("Vulnerability Checks: 19+ types")
    print("\nReady on http://127.0.0.1:8000")
    print("Send POST to /scan with 'multi_llm': true")
    print("=" * 80)
    uvicorn.run(app, host="127.0.0.1", port=8000)