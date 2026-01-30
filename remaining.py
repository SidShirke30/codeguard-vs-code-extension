def detect_javascript_vulnerabilities(code: str) -> List[str]:
    """
    SEMANTIC JavaScript vulnerability detection
    Uses AI to understand code intent, not just pattern matching
    Adapts to ANY coding style or syntax variation
    """
    vulnerabilities = []
    
    # Quick pre-scan for obvious issues (fast path)
    quick_patterns = {
        'innerHTML': 'XSS risk detected',
        'eval(': 'Code injection risk detected',
        'Math.random': 'Weak randomness detected',
        'process.env': None,  # This is GOOD - ignore if present
    }
    
    quick_flags = {}
    for pattern, message in quick_patterns.items():
        if pattern in code and message:
            quick_flags[pattern] = message
    
    # If quick scan found major issues, do deep semantic analysis
    if quick_flags or len(code) > 200:
        prompt = f"""Analyze this JavaScript code for security vulnerabilities. Think like an attacker.

ANALYZE FOR (but not limited to):
1. Injection flaws: SQL, Command, Code (eval, Function, etc.)
2. XSS: innerHTML, document.write, unsanitized output
3. Authentication: Hardcoded secrets, weak tokens
4. Cryptography: Weak hashing (MD5/SHA1), Math.random for security
5. Path traversal: Unsafe file operations, ../ patterns
6. SSRF: Unvalidated HTTP requests
7. Insecure deserialization
8. Logic flaws: Race conditions, missing validation

FOR EACH VULNERABILITY:
- Specify exact line number if possible
- Describe the risk in 10 words or less
- Rate severity: CRITICAL/HIGH/MEDIUM/LOW

Return ONLY JSON array:
[
  {{"line": 5, "issue": "SQL injection via string concatenation", "severity": "CRITICAL"}},
  {{"line": 12, "issue": "XSS: innerHTML with user input", "severity": "HIGH"}}
]

CODE TO ANALYZE:
{code[:2000]}"""  # Limit for token efficiency

        try:
            result = call_gpt4(prompt, temperature=0.3)
            
            if result["success"]:
                response = result["response"].strip()
                
                # Extract JSON even if wrapped in text
                json_match = re.search(r'\[.*\]', response, re.DOTALL)
                if json_match:
                    issues = json.loads(json_match.group(0))
                    
                    for issue in issues:
                        line = issue.get('line', '?')
                        desc = issue.get('issue', 'Security issue')
                        severity = issue.get('severity', 'MEDIUM')
                        
                        vulnerabilities.append(f"Line {line}: [{severity}] {desc}")
        
        except Exception as e:
            # Fallback to pattern-based if AI fails
            pass
    
    # Fallback: Basic pattern detection (always runs as backup)
    lines = code.split('\n')
    
    # Generic dangerous patterns (not syntax-specific)
    danger_indicators = [
        (r'\.innerHTML\s*=(?!\s*["\'])', 'XSS: Dynamic innerHTML assignment'),
        (r'\beval\s*\(', 'Code injection: eval() found'),
        (r'Function\s*\(', 'Code injection: Function() constructor'),
        (r'["\'][^"\']*SELECT.*FROM.*["\'].*\+', 'SQL injection: String concatenation in query'),
        (r'Math\.random\s*\(', 'Weak random: Use crypto.randomBytes()'),
        (r'(password|api_key|secret|token)\s*=\s*["\'][^"\']{3,}["\']', 'Hardcoded credential'),
        (r'exec\s*\([^)]*\+', 'Command injection: exec() with concatenation'),
        (r'\.\./', 'Path traversal: ../ detected'),
        (r'fetch\s*\([^)]*request\.', 'SSRF: fetch() with user input'),
    ]
    
    for i, line in enumerate(lines, 1):
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            continue
        
        for pattern, message in danger_indicators:
            if re.search(pattern, line, re.IGNORECASE):
                vuln_msg = f"Line {i}: {message}"
                if vuln_msg not in vulnerabilities:  # Avoid duplicates
                    vulnerabilities.append(vuln_msg)
                break
    
    return vulnerabilities
