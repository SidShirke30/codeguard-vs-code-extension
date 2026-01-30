# 🛡️ CodeGuard AI - VS Code Extension

An AI-powered code security analyzer that automatically detects vulnerabilities, syntax errors, and provides instant fixes directly in Visual Studio Code.

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![VS Code](https://img.shields.io/badge/VS%20Code-1.80.0+-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

## ✨ Features

- 🔍 **AI-Powered Vulnerability Detection** - Detects SQL injection, XSS, insecure deserialization, and more
- 🔒 **Security Issue Identification** - Comprehensive security analysis using multiple AI models
- 🛠️ **Automatic Code Fixes** - AI generates secure, fixed versions of your code
- 📊 **Detailed Analysis Reports** - Visual reports with severity levels and risk scores
- 📁 **Multi-File Workspace Scanning** - Scan single files or entire projects at once
- 🔧 **Syntax Error Detection** - Catches syntax issues before runtime
- 🎯 **Smart File Selection** - Searchable file picker for targeted scanning

## 📸 Screenshots

### Sidebar Interface
The CodeGuard sidebar provides quick access to scanning features:
- Scan current file with one click
- Scan multiple files with intelligent selection
- Test backend connection

### Security Analysis Results
Get detailed vulnerability reports with:
- Risk score (0-100)
- Severity classification (Critical, High, Medium, Low)
- Specific vulnerability descriptions
- AI-generated fixes

### Multi-File Scan Results
Aggregate view of multiple files showing:
- Total vulnerabilities across project
- File-by-file breakdown
- Overall risk assessment
- Interactive file navigation

## 🚀 Installation

### Prerequisites
- Visual Studio Code 1.80.0 or higher
- Backend server running on `http://127.0.0.1:8000` (see Backend Setup below)

### Install Extension

**Option 1: From .vsix file**
```bash
code --install-extension codeguard-2.0.0.vsix
```

**Option 2: Manual installation**
1. Download the `.vsix` file from releases
2. Open VS Code
3. Go to Extensions (`Ctrl+Shift+X`)
4. Click on `...` (More Actions) → `Install from VSIX...`
5. Select the downloaded `.vsix` file
6. Reload VS Code

## 🔧 Backend Setup

CodeGuard requires a backend server to process AI analysis. 

### Quick Start
```bash
# Navigate to backend directory
cd code

# Activate virtual environment
.venv\Scripts\Activate.ps1  # Windows
source .venv/bin/activate     # Mac/Linux

# Install dependencies
pip install -r requirements.txt

# Run the backend server
python main.py
```

The backend should start on `http://127.0.0.1:8000`

## 📖 Usage

### Scan Current File
1. Open any code file in VS Code
2. Press `Ctrl+Shift+G` (Windows/Linux) or `Cmd+Shift+G` (Mac)
3. Or click "🔍 Scan Current File" in the CodeGuard sidebar
4. View results in the side panel

### Scan Multiple Files
1. Click "📁 Scan All Files" in the CodeGuard sidebar
2. Choose:
   - **Select Specific Files**: Search and select files to scan
   - **Scan All Files**: Scan entire workspace
3. View aggregated results with file-by-file breakdown

### Apply Fixes
1. After scanning, review the AI-generated fixed code
2. Click "✅ Apply Fix to Editor" to replace your code
3. Or click "📋 Copy Fixed Code" to copy to clipboard

### Keyboard Shortcuts
- `Ctrl+Shift+G` - Scan current file
- `Ctrl+Shift+Alt+G` - Scan workspace (multi-file)

## 🎯 Supported Languages

CodeGuard can analyze code in multiple languages:
- Python (`.py`)
- JavaScript (`.js`)
- TypeScript (`.ts`, `.tsx`)
- Java (`.java`)
- C/C++ (`.c`, `.cpp`, `.h`, `.hpp`)
- Go (`.go`)
- Rust (`.rs`)
- PHP (`.php`)
- Ruby (`.rb`)
- SQL (`.sql`)
- Kotlin (`.kt`)
- Swift (`.swift`)

## 🔐 Security Vulnerabilities Detected

CodeGuard identifies various security issues including:
- **SQL Injection** - Unsafe database queries
- **Cross-Site Scripting (XSS)** - Unescaped user input
- **Command Injection** - Unsafe command execution
- **Path Traversal** - Insecure file path handling
- **Insecure Deserialization** - Unsafe object deserialization
- **Hard-coded Credentials** - Passwords in source code
- **Weak Cryptography** - Outdated encryption methods
- **And more...**

## 📊 Risk Scoring

CodeGuard assigns risk scores to help prioritize fixes:
- **0-25**: Low risk (green)
- **26-50**: Medium risk (yellow)
- **51-75**: High risk (orange)
- **76-100**: Critical risk (red)

## 🛠️ Development

### Build from Source

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/codeguard-vscode-extension.git
cd codeguard-vscode-extension/extension

# Install dependencies
npm install

# Compile TypeScript
npm run compile

# Package the extension
npm run package
```

### Project Structure
```
extension/
├── src/
│   ├── extension.ts      # Main extension logic
│   └── sidebarView.ts    # Sidebar UI
├── out/                  # Compiled JavaScript
├── resources/            # Icons and assets
├── package.json          # Extension manifest
└── tsconfig.json         # TypeScript config
```

## 🐛 Troubleshooting

### Backend Connection Failed
- Ensure backend server is running on `http://127.0.0.1:8000`
- Check terminal for backend error messages
- Verify Python dependencies are installed

### No Files Found
- Make sure you have a workspace folder open
- Check that your files have supported extensions
- Verify files aren't in excluded directories (node_modules, .venv, etc.)

### Scan Timeout
- Large files may take longer to process
- Check backend server logs for errors
- Try scanning smaller files first

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 👨‍💻 Author

**Gauri Choudhari and Siddhi Shirke**

## 🙏 Acknowledgments

- Built with TypeScript and VS Code Extension API
- Powered by AI models for vulnerability detection
- Uses multiple syntax checking tools for comprehensive analysis

## 📞 Support

If you encounter any issues or have questions:
- Open an issue on GitHub
- Check the troubleshooting section above

---

**⭐ If you find this extension helpful, please give it a star on GitHub!**