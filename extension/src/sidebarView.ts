import * as vscode from "vscode";

export class CodeGuardSidebar implements vscode.WebviewViewProvider {
  public static readonly viewType = "codeguard-chat";

  constructor(private readonly context: vscode.ExtensionContext) {}

  resolveWebviewView(webviewView: vscode.WebviewView) {
    console.log("🎨 CodeGuard Sidebar: Resolving webview");
    
    webviewView.webview.options = {
      enableScripts: true
    };

    webviewView.webview.html = this.getHtmlContent();

    webviewView.webview.onDidReceiveMessage(message => {
      console.log("📨 Sidebar received message:", message.command);
      
      if (message.command === "scan") {
        vscode.window.showInformationMessage("🔍 Starting CodeGuard scan...");
        vscode.commands.executeCommand("codeguard.analyzeAndFix");
      } else if (message.command === "scanWorkspace") {
        vscode.window.showInformationMessage("📁 Starting multi-file workspace scan...");
        vscode.commands.executeCommand("codeguard.scanWorkspace");
      } else if (message.command === "test") {
        vscode.window.showInformationMessage("✅ Sidebar is working!");
      }
    });
    
    console.log("✅ CodeGuard Sidebar: Webview resolved");
  }

  private getHtmlContent(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CodeGuard</title>
    <style>
        body {
            font-family: var(--vscode-font-family);
            padding: 16px;
            color: var(--vscode-foreground);
            background: var(--vscode-editor-background);
        }
        
        h3 {
            margin-top: 0;
            color: var(--vscode-foreground);
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .container {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        
        button {
            padding: 12px 16px;
            width: 100%;
            background: var(--vscode-button-background);
            color: var(--vscode-button-foreground);
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 500;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            transition: background 0.2s;
        }
        
        button:hover {
            background: var(--vscode-button-hoverBackground);
        }
        
        button:active {
            transform: scale(0.98);
        }
        
        #scan {
            background: var(--vscode-button-background);
        }
        
        #scanWorkspace {
            background: #28a745;
            color: white;
        }
        
        #scanWorkspace:hover {
            background: #1e7e34;
        }
        
        #test {
            background: var(--vscode-button-secondaryBackground);
            color: var(--vscode-button-secondaryForeground);
        }
        
        #test:hover {
            background: var(--vscode-button-secondaryHoverBackground);
        }
        
        #status {
            margin-top: 8px;
            padding: 12px;
            background: var(--vscode-editor-background);
            border: 1px solid var(--vscode-panel-border);
            border-radius: 4px;
            font-size: 13px;
            min-height: 40px;
            display: none;
        }
        
        #status.visible {
            display: block;
        }
        
        .info-box {
            background: var(--vscode-textCodeBlock-background);
            padding: 12px;
            border-radius: 4px;
            border-left: 3px solid var(--vscode-button-background);
            margin-top: 12px;
            font-size: 12px;
            line-height: 1.6;
        }
        
        .info-box p {
            margin: 8px 0;
        }
        
        .divider {
            height: 1px;
            background: var(--vscode-panel-border);
            margin: 16px 0;
        }
        
        .emoji {
            font-size: 18px;
        }
        
        .button-group {
            display: flex;
            flex-direction: column;
            gap: 8px;
            margin-bottom: 16px;
        }
        
        .badge {
            display: inline-block;
            background: rgba(40, 167, 69, 0.2);
            color: #28a745;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 10px;
            font-weight: bold;
            margin-left: 4px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h3><span class="emoji">🛡</span> CodeGuard AI</h3>

        <div class="button-group">
            <button id="scan">
                <span class="emoji">🔍</span>
                <span>Scan Current File</span>
            </button>

            <button id="scanWorkspace">
                <span class="emoji">📁</span>
                <span>Scan All Files <span class="badge">NEW</span></span>
            </button>
        </div>

        <button id="test">
            <span class="emoji">✅</span>
            <span>Test Connection</span>
        </button>

        <div id="status"></div>

        <div class="divider"></div>

        <div class="info-box">
            <p><strong>Features:</strong></p>
            <p>✨ AI-powered vulnerability detection</p>
            <p>🔒 Security issue identification</p>
            <p>🛠️ Automatic code fixes</p>
            <p>📊 Detailed analysis reports</p>
            <p>📁 Multi-file workspace scanning <span class="badge">NEW</span></p>
        </div>

        <div class="info-box">
            <p><strong>Keyboard Shortcuts:</strong></p>
            <p><code>Ctrl+Shift+G</code> - Scan Current File</p>
            <p><code>Ctrl+Shift+Alt+G</code> - Scan Workspace</p>
            <p><em style="font-size: 11px; color: #888;">(Mac: use Cmd instead of Ctrl)</em></p>
        </div>
    </div>

    <script>
        const vscode = acquireVsCodeApi();
        const statusDiv = document.getElementById("status");

        console.log("✅ Sidebar webview script loaded");

        document.getElementById("scan").onclick = () => {
            showStatus("🔄 Scanning current file...", "var(--vscode-charts-blue)");
            vscode.postMessage({ command: "scan" });
        };

        document.getElementById("scanWorkspace").onclick = () => {
            showStatus("📁 Starting workspace scan...", "var(--vscode-charts-green)");
            vscode.postMessage({ command: "scanWorkspace" });
        };

        document.getElementById("test").onclick = () => {
            showStatus("✅ Sidebar is working correctly!", "var(--vscode-charts-green)");
            vscode.postMessage({ command: "test" });
            setTimeout(() => hideStatus(), 3000);
        };

        function showStatus(message, color) {
            statusDiv.textContent = message;
            statusDiv.style.borderLeftColor = color;
            statusDiv.style.borderLeftWidth = "3px";
            statusDiv.style.borderLeftStyle = "solid";
            statusDiv.classList.add("visible");
        }

        function hideStatus() {
            statusDiv.classList.remove("visible");
        }

        // Listen for messages from extension
        window.addEventListener('message', event => {
            const message = event.data;
            if (message.type === 'status') {
                showStatus(message.text, message.color || "var(--vscode-charts-blue)");
            }
        });
    </script>
</body>
</html>`;
  }
}