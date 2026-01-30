import * as vscode from 'vscode';
import { CodeGuardSidebar } from "./sidebarView";
import * as path from 'path';
import * as fs from 'fs';

const BACKEND_URL = "http://127.0.0.1:8000/scan";

// Create output channel for logging
const outputChannel = vscode.window.createOutputChannel("CodeGuard");

function log(message: string) {
    const timestamp = new Date().toLocaleTimeString();
    outputChannel.appendLine(`[${timestamp}] ${message}`);
    console.log(`[CodeGuard] ${message}`);
}

// NEW: Scan multiple files
async function scanWithBackend(code: string, filename?: string) {
    log(`🔍 Starting scan${filename ? ` for ${filename}` : ''}...`);
    log(`📡 Backend URL: ${BACKEND_URL}`);
    log(`📝 Code length: ${code.length}`);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => {
        log("⏱️ Request timeout!");
        controller.abort();
    }, 90000); // Increased to 90 seconds for multi-file

    try {
        log("📤 Sending request to backend...");
        
        const response = await fetch(BACKEND_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                code,
                multi_llm: true,
                filename: filename // Add filename for better tracking
            }),
            signal: controller.signal
        } as any);

        clearTimeout(timeoutId);
        
        log(`📥 Response status: ${response.status}`);

        if (!response.ok) {
            const errorText = await response.text();
            log(`❌ Backend error: ${errorText}`);
            throw new Error(`Backend returned ${response.status}: ${errorText}`);
        }

        const result = await response.json();
        log("✅ Scan complete!");
        return result;

    } catch (error: any) {
        clearTimeout(timeoutId);
        log(`💥 Fetch error: ${error.message}`);
        
        if (error.name === 'AbortError') {
            throw new Error('Request timed out after 90 seconds. Backend might be processing...');
        }
        
        if (error.message.includes('fetch') || error.message.includes('ECONNREFUSED')) {
            throw new Error('Cannot connect to backend at http://127.0.0.1:8000 - Is it running?');
        }
        
        throw error;
    }
}

// NEW: Get all code files in workspace
async function getAllCodeFiles(): Promise<string[]> {
    const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
    if (!workspaceFolder) {
        return [];
    }

    const codeExtensions = [
        '**/*.{py,js,ts,jsx,tsx,java,cpp,c,h,hpp,sql,php,rb,go,rs,kt,swift}'
    ];
    
    const files: string[] = [];
    
    for (const pattern of codeExtensions) {
        const foundFiles = await vscode.workspace.findFiles(
            pattern,
            '**/node_modules/**,**/venv/**,**/.git/**,**/dist/**,**/build/**,**/.venv/**',
            100 // Limit to 100 files
        );
        files.push(...foundFiles.map(f => f.fsPath));
    }
    
    log(`📁 Found ${files.length} code files in workspace`);
    return files;
}

// NEW: Show multi-file results with aggregated data
function showMultiFileResults(results: Map<string, any>) {
    log("📊 Showing multi-file results panel");
    
    const panel = vscode.window.createWebviewPanel(
        "codeguardMultiResults",
        "CodeGuard Multi-File Scan Results",
        vscode.ViewColumn.Beside,
        { enableScripts: true }
    );

    // Aggregate statistics
    let totalVulns = 0;
    let totalCritical = 0;
    let totalHigh = 0;
    let totalMedium = 0;
    let totalLow = 0;
    let totalSyntaxErrors = 0;
    let avgRiskScore = 0;

    const fileReports: string[] = [];
    
    results.forEach((result, filename) => {
        const basename = path.basename(filename);
        const vulnCount = result.scan_results.vulnerabilities.length;
        const syntaxErrorCount = result.syntax_check?.errors?.length || 0;
        
        totalVulns += vulnCount;
        totalCritical += result.scan_results.severity_counts.critical;
        totalHigh += result.scan_results.severity_counts.high;
        totalMedium += result.scan_results.severity_counts.medium;
        totalLow += result.scan_results.severity_counts.low;
        totalSyntaxErrors += syntaxErrorCount;
        avgRiskScore += result.scan_results.risk_score;
        
        const riskColor = result.scan_results.risk_score > 70 ? '#d32f2f' : 
                         result.scan_results.risk_score > 40 ? '#f57c00' : '#689f38';
        
        fileReports.push(`
            <div class="file-card" style="border-left-color: ${riskColor}">
                <div class="file-header">
                    <h4>📄 ${basename}</h4>
                    <span class="risk-badge" style="background: ${riskColor}">
                        Risk: ${result.scan_results.risk_score}/100
                    </span>
                </div>
                <div class="file-stats">
                    <span class="stat">🔍 Vulnerabilities: ${vulnCount}</span>
                    <span class="stat">🔧 Syntax Errors: ${syntaxErrorCount}</span>
                </div>
                <div class="severity-row">
                    <span class="severity critical">C: ${result.scan_results.severity_counts.critical}</span>
                    <span class="severity high">H: ${result.scan_results.severity_counts.high}</span>
                    <span class="severity medium">M: ${result.scan_results.severity_counts.medium}</span>
                    <span class="severity low">L: ${result.scan_results.severity_counts.low}</span>
                </div>
                <button class="view-details-btn" onclick="viewFile('${filename.replace(/\\/g, '\\\\')}')">
                    View Details
                </button>
            </div>
        `);
    });

    avgRiskScore = Math.round(avgRiskScore / results.size);

    panel.webview.html = `
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { 
                    font-family: 'Segoe UI', sans-serif; 
                    padding: 20px; 
                    background: #1e1e1e; 
                    color: #d4d4d4; 
                }
                h2 { 
                    color: #4ec9b0; 
                    margin: 0 0 24px 0;
                    display: flex;
                    align-items: center;
                    gap: 12px;
                }
                .summary-box { 
                    background: linear-gradient(135deg, #2d2d2d 0%, #252526 100%);
                    padding: 24px; 
                    border-radius: 8px; 
                    margin: 0 0 24px 0; 
                    border: 1px solid #3c3c3c;
                    box-shadow: 0 4px 6px rgba(0,0,0,0.3);
                }
                .summary-grid {
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                    gap: 16px;
                    margin-top: 16px;
                }
                .summary-item {
                    background: #1e1e1e;
                    padding: 16px;
                    border-radius: 6px;
                    border-left: 4px solid #007acc;
                }
                .summary-item h3 {
                    margin: 0 0 8px 0;
                    font-size: 14px;
                    color: #888;
                    text-transform: uppercase;
                }
                .summary-item .value {
                    font-size: 32px;
                    font-weight: bold;
                    color: #4ec9b0;
                }
                .file-grid {
                    display: grid;
                    grid-template-columns: repeat(auto-fill, minmax(350px, 1fr));
                    gap: 16px;
                }
                .file-card {
                    background: #2d2d2d;
                    border-radius: 8px;
                    padding: 16px;
                    border-left: 4px solid #007acc;
                    transition: all 0.3s ease;
                }
                .file-card:hover {
                    transform: translateY(-2px);
                    box-shadow: 0 4px 12px rgba(0,0,0,0.4);
                }
                .file-header {
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    margin-bottom: 12px;
                }
                .file-header h4 {
                    margin: 0;
                    color: #dcdcaa;
                    font-size: 16px;
                }
                .risk-badge {
                    padding: 4px 12px;
                    border-radius: 12px;
                    font-size: 12px;
                    font-weight: bold;
                    color: white;
                }
                .file-stats {
                    display: flex;
                    gap: 16px;
                    margin-bottom: 12px;
                    font-size: 13px;
                    color: #888;
                }
                .severity-row {
                    display: flex;
                    gap: 8px;
                    margin-bottom: 12px;
                }
                .severity { 
                    display: inline-block; 
                    padding: 4px 8px; 
                    border-radius: 4px; 
                    font-size: 11px;
                    font-weight: bold;
                }
                .critical { background: #d32f2f; color: white; }
                .high { background: #f57c00; color: white; }
                .medium { background: #fbc02d; color: #000; }
                .low { background: #689f38; color: white; }
                .view-details-btn {
                    width: 100%;
                    padding: 10px;
                    background: #007acc;
                    color: white;
                    border: none;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 13px;
                    font-weight: 500;
                    transition: background 0.2s;
                }
                .view-details-btn:hover {
                    background: #005a9e;
                }
                h3.section-title {
                    color: #dcdcaa;
                    margin: 32px 0 16px 0;
                    font-size: 20px;
                }
            </style>
        </head>
        <body>
            <h2>🛡 Multi-File Security Scan Results</h2>
            
            <div class="summary-box">
                <h3 style="margin: 0 0 16px 0; color: #4ec9b0;">📊 Overall Statistics</h3>
                <div class="summary-grid">
                    <div class="summary-item">
                        <h3>Files Scanned</h3>
                        <div class="value">${results.size}</div>
                    </div>
                    <div class="summary-item" style="border-left-color: #d32f2f;">
                        <h3>Total Vulnerabilities</h3>
                        <div class="value" style="color: #f48771;">${totalVulns}</div>
                    </div>
                    <div class="summary-item" style="border-left-color: #f57c00;">
                        <h3>Syntax Errors</h3>
                        <div class="value" style="color: #f57c00;">${totalSyntaxErrors}</div>
                    </div>
                    <div class="summary-item" style="border-left-color: #fbc02d;">
                        <h3>Avg Risk Score</h3>
                        <div class="value" style="color: #fbc02d;">${avgRiskScore}/100</div>
                    </div>
                </div>
                
                <div style="margin-top: 20px; padding-top: 20px; border-top: 1px solid #3c3c3c;">
                    <h3 style="margin: 0 0 12px 0; font-size: 14px; color: #888;">SEVERITY BREAKDOWN</h3>
                    <div style="display: flex; gap: 16px;">
                        <span class="severity critical">Critical: ${totalCritical}</span>
                        <span class="severity high">High: ${totalHigh}</span>
                        <span class="severity medium">Medium: ${totalMedium}</span>
                        <span class="severity low">Low: ${totalLow}</span>
                    </div>
                </div>
            </div>

            <h3 class="section-title">📁 Individual File Reports</h3>
            <div class="file-grid">
                ${fileReports.join('')}
            </div>

            <script>
                const vscode = acquireVsCodeApi();
                
                function viewFile(filepath) {
                    vscode.postMessage({ 
                        command: "openFile", 
                        filepath: filepath 
                    });
                }
            </script>
        </body>
        </html>
    `;

    panel.webview.onDidReceiveMessage(async message => {
        if (message.command === "openFile") {
            log(`📂 Opening file: ${message.filepath}`);
            const uri = vscode.Uri.file(message.filepath);
            const doc = await vscode.workspace.openTextDocument(uri);
            await vscode.window.showTextDocument(doc);
            
            // Optionally, scan single file to show detailed results
            const code = doc.getText();
            const result = results.get(message.filepath);
            if (result) {
                showResultsPanel(result);
            }
        }
    });
}

// Original single file results panel (unchanged)
function showResultsPanel(result: any) {
    log("📊 Showing results panel");
    
    // DEBUG LOGGING
    log("🔍 DEBUG: Checking result object...");
    log(`DEBUG: result has syntax_check = ${!!result.syntax_check}`);
    
    if (result.syntax_check) {
        log("✅ syntax_check EXISTS");
        log(`  - errors count: ${result.syntax_check.errors?.length || 0}`);
        log(`  - tool: ${result.syntax_check.tool_used}`);
        log(`  - total_issues: ${result.syntax_check.total_issues}`);
    } else {
        log("❌ syntax_check is MISSING!");
    }
    
    const panel = vscode.window.createWebviewPanel(
        "codeguardResults",
        "CodeGuard Scan Results",
        vscode.ViewColumn.Beside,
        { enableScripts: true }
    );

    // Security vulnerabilities
    const vulns = result.scan_results.vulnerabilities
        .map((v: string) => `<li>${v}</li>`)
        .join("");

    // Syntax errors
    const syntaxErrors = result.syntax_check?.errors || [];
    const hasSyntaxErrors = syntaxErrors.length > 0;
    
    log(`📝 Building UI with ${syntaxErrors.length} syntax errors`);
    
    const syntaxErrorsHtml = hasSyntaxErrors
        ? syntaxErrors.map((err: string) => `<li class="syntax-error-item">${err}</li>`).join("")
        : '<li style="color: #51cf66;">✅ No syntax errors detected!</li>';

    panel.webview.html = `
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { 
                    font-family: sans-serif; 
                    padding: 16px; 
                    background: #1e1e1e; 
                    color: #d4d4d4; 
                }
                h2 { color: #4ec9b0; margin-top: 0; }
                h3 { color: #dcdcaa; margin-top: 24px; }
                .stats { 
                    background: #2d2d2d; 
                    padding: 15px; 
                    border-radius: 6px; 
                    margin: 15px 0; 
                    border-left: 4px solid #007acc;
                }
                .stats p { margin: 8px 0; }
                ul { 
                    background: #252526; 
                    padding: 16px 16px 16px 32px; 
                    border-radius: 6px; 
                    max-height: 300px;
                    overflow-y: auto;
                }
                li { 
                    margin: 8px 0; 
                    line-height: 1.6; 
                    color: #ce9178;
                }
                .syntax-error-item {
                    color: #f48771 !important;
                    background: rgba(244, 135, 113, 0.1);
                    padding: 4px 8px;
                    border-radius: 3px;
                    border-left: 3px solid #f48771;
                }
                .syntax-section {
                    background: #2d2d2d;
                    padding: 16px;
                    border-radius: 6px;
                    margin: 15px 0;
                    border-left: 4px solid #f48771;
                }
                .syntax-section h3 {
                    margin-top: 0;
                    color: #f48771;
                }
                .tool-badge {
                    display: inline-block;
                    background: rgba(78, 201, 176, 0.2);
                    color: #4ec9b0;
                    padding: 2px 8px;
                    border-radius: 3px;
                    font-size: 11px;
                    font-weight: bold;
                    margin-left: 8px;
                }
                pre { 
                    background: #1e1e1e; 
                    color: #0f0; 
                    padding: 12px; 
                    border-radius: 6px; 
                    white-space: pre-wrap; 
                    word-wrap: break-word; 
                    overflow-x: auto;
                    max-height: 400px;
                    overflow-y: auto;
                    border: 1px solid #3c3c3c;
                }
                button { 
                    background: #007acc; 
                    color: white; 
                    border: none; 
                    padding: 10px 20px; 
                    border-radius: 4px; 
                    cursor: pointer; 
                    font-size: 14px; 
                    margin-top: 12px;
                    margin-right: 8px;
                }
                button:hover { background: #005a9e; }
                .copy-btn { background: #28a745; }
                .copy-btn:hover { background: #1e7e34; }
                .severity { 
                    display: inline-block; 
                    padding: 2px 6px; 
                    border-radius: 3px; 
                    font-size: 11px;
                    font-weight: bold;
                }
                .critical { background: #d32f2f; }
                .high { background: #f57c00; }
                .medium { background: #fbc02d; color: #000; }
                .low { background: #689f38; }
            </style>
        </head>
        <body>
            <h2>🛡 CodeGuard Security Analysis Results</h2>
            
            <div class="stats">
                <p><b>📊 Total Issues Found:</b> ${result.scan_results.total_issues}</p>
                <p><b>⚠️ Risk Score:</b> ${result.scan_results.risk_score}/100</p>
                <p>
                    <span class="severity critical">Critical: ${result.scan_results.severity_counts.critical}</span>
                    <span class="severity high">High: ${result.scan_results.severity_counts.high}</span>
                    <span class="severity medium">Medium: ${result.scan_results.severity_counts.medium}</span>
                    <span class="severity low">Low: ${result.scan_results.severity_counts.low}</span>
                </p>
                ${result.confidence_score ? `<p><b>🤖 AI Confidence:</b> ${result.confidence_score}%</p>` : ''}
            </div>

            <div class="syntax-section">
                <h3>
                    🔧 Syntax Analysis
                    <span class="tool-badge">${result.syntax_check?.tool_used || 'N/A'}</span>
                </h3>
                <ul>${syntaxErrorsHtml}</ul>
                ${hasSyntaxErrors ? `
                    <p style="color: #f48771; margin-top: 12px; font-weight: bold;">
                        ⚠️ Found ${syntaxErrors.length} syntax issue(s)
                    </p>
                ` : ''}
            </div>

            <h3>🔍 Security Vulnerabilities</h3>
            <ul>${vulns || '<li style="color: #51cf66;">✅ No vulnerabilities detected! Your code looks secure.</li>'}</ul>

            <h3>🔧 AI-Fixed Code</h3>
            <pre id="code">${result.fixed_code || "No fixes were applied"}</pre>

            <button onclick="applyFix()">✅ Apply Fix to Editor</button>
            <button class="copy-btn" onclick="copyCode()">📋 Copy Fixed Code</button>

            <script>
                const vscode = acquireVsCodeApi();
                
                function applyFix() {
                    const code = document.getElementById("code").innerText;
                    if (code === "No fixes were applied") {
                        alert("No fixes to apply!");
                        return;
                    }
                    vscode.postMessage({ command: "applyFix", code });
                }
                
                function copyCode() {
                    const code = document.getElementById("code").innerText;
                    navigator.clipboard.writeText(code).then(() => {
                        const btn = event.target;
                        const originalText = btn.textContent;
                        btn.textContent = "✅ Copied!";
                        setTimeout(() => { btn.textContent = originalText; }, 2000);
                    });
                }
            </script>
        </body>
        </html>
    `;

    panel.webview.onDidReceiveMessage(async message => {
        if (message.command === "applyFix") {
            if (!message.code || message.code.length < 10) {
                vscode.window.showErrorMessage("Invalid fixed code received");
                return;
            }

            log("✏️ Applying fix to editor");
            
            const editor = vscode.window.activeTextEditor;
            if (!editor) {
                vscode.window.showErrorMessage("No active editor");
                return;
            }

            await editor.edit(editBuilder => {
                const fullRange = new vscode.Range(
                    editor.document.positionAt(0),
                    editor.document.positionAt(editor.document.getText().length)
                );
                editBuilder.replace(fullRange, message.code);
            });

            vscode.window.showInformationMessage("✅ Fix applied successfully");
            log("✅ Fix applied to editor");
        }
    });
}

export function activate(context: vscode.ExtensionContext) {
    log("🚀 CodeGuard extension is activating...");
    
    outputChannel.show(true);

    // EXISTING: Single file scan command (Ctrl+Shift+G)
    const scanCommand = vscode.commands.registerCommand(
        "codeguard.analyzeAndFix",
        async () => {
            log("⚡ Scan command triggered");
            
            const editor = vscode.window.activeTextEditor;
            if (!editor) {
                log("❌ No active editor found");
                vscode.window.showErrorMessage("❌ No active editor found");
                return;
            }

            const code = editor.document.getText();
            
            if (!code || code.trim().length === 0) {
                log("❌ No code to analyze");
                vscode.window.showErrorMessage("❌ No code to analyze");
                return;
            }

            log(`📝 Analyzing ${code.length} characters of code`);

            await vscode.window.withProgress(
                {
                    location: vscode.ProgressLocation.Notification,
                    title: "CodeGuard scanning with AI...",
                    cancellable: false
                },
                async (progress) => {
                    try {
                        progress.report({ message: "Connecting to backend..." });
                        log("🔌 Attempting connection...");
                        
                        const filename = editor.document.fileName;
                        const result = await scanWithBackend(code, filename);
                        
                        progress.report({ message: "Analysis complete!" });
                        log("✅ Results received");
                        
                        showResultsPanel(result);
                        
                    } catch (err: any) {
                        log(`❌ Scan failed: ${err.message}`);
                        vscode.window.showErrorMessage(
                            `CodeGuard Scan Failed: ${err.message}`
                        );
                    }
                }
            );
        }
    );

    // NEW: Multi-file scan command with file selection
    const multiScanCommand = vscode.commands.registerCommand(
        "codeguard.scanWorkspace",
        async () => {
            log("📁 Multi-file workspace scan triggered");

            const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
            if (!workspaceFolder) {
                vscode.window.showErrorMessage("❌ No workspace folder open");
                return;
            }

            // Get all code files
            const files = await getAllCodeFiles();
            
            if (files.length === 0) {
                vscode.window.showWarningMessage("⚠️ No code files found in workspace");
                return;
            }

            // NEW: Show file picker with search
            const scanOption = await vscode.window.showQuickPick(
                [
                    {
                        label: "$(file-code) Select Specific Files",
                        description: "Choose which files to scan",
                        action: "select"
                    },
                    {
                        label: "$(files) Scan All Files",
                        description: `Scan all ${files.length} code files`,
                        action: "all"
                    }
                ],
                {
                    placeHolder: `Found ${files.length} code files. What would you like to do?`
                }
            );

            if (!scanOption) {
                return;
            }

            let filesToScan: string[] = [];

            if (scanOption.action === "select") {
                // Show multi-select file picker with search
                const fileItems = files.map(file => ({
                    label: path.basename(file),
                    description: path.relative(workspaceFolder.uri.fsPath, path.dirname(file)),
                    filePath: file,
                    picked: false
                }));

                const selectedFiles = await vscode.window.showQuickPick(fileItems, {
                    canPickMany: true,
                    placeHolder: "🔍 Search and select files to scan (use ↑↓ to navigate, Space to select, Enter to confirm)",
                    matchOnDescription: true,
                    matchOnDetail: true
                });

                if (!selectedFiles || selectedFiles.length === 0) {
                    vscode.window.showInformationMessage("❌ No files selected");
                    return;
                }

                filesToScan = selectedFiles.map(f => f.filePath);
                log(`📋 User selected ${filesToScan.length} files`);
                
            } else {
                // Scan all files
                filesToScan = files;
                log(`📋 Scanning all ${filesToScan.length} files`);
            }

            const results = new Map<string, any>();
            let successCount = 0;
            let errorCount = 0;

            await vscode.window.withProgress(
                {
                    location: vscode.ProgressLocation.Notification,
                    title: "CodeGuard Multi-File Scan",
                    cancellable: true
                },
                async (progress, token) => {
                    for (let i = 0; i < filesToScan.length; i++) {
                        if (token.isCancellationRequested) {
                            log("🛑 Scan cancelled by user");
                            break;
                        }

                        const file = filesToScan[i];
                        const basename = path.basename(file);
                        
                        progress.report({
                            message: `Scanning ${basename} (${i + 1}/${filesToScan.length})`,
                            increment: (100 / filesToScan.length)
                        });

                        try {
                            log(`🔍 Scanning: ${basename}`);
                            const content = fs.readFileSync(file, 'utf-8');
                            
                            // Skip empty files
                            if (!content.trim()) {
                                log(`⏭️ Skipping empty file: ${basename}`);
                                continue;
                            }

                            const result = await scanWithBackend(content, basename);
                            results.set(file, result);
                            successCount++;
                            
                        } catch (err: any) {
                            log(`❌ Failed to scan ${basename}: ${err.message}`);
                            errorCount++;
                        }

                        // Add small delay to avoid overwhelming backend
                        await new Promise(resolve => setTimeout(resolve, 500));
                    }

                    progress.report({ message: "Generating report..." });
                }
            );

            if (results.size === 0) {
                vscode.window.showErrorMessage("❌ No files were successfully scanned");
                return;
            }

            log(`✅ Scan complete: ${successCount} success, ${errorCount} errors`);
            
            // Show aggregated results
            showMultiFileResults(results);
            
            vscode.window.showInformationMessage(
                `✅ Scanned ${successCount} files successfully${errorCount > 0 ? ` (${errorCount} errors)` : ''}`
            );
        }
    );

    context.subscriptions.push(scanCommand, multiScanCommand);

    log("📋 Registering sidebar provider...");
    const sidebarProvider = new CodeGuardSidebar(context);
    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider(
            CodeGuardSidebar.viewType,
            sidebarProvider
        )
    );
    
    log("✅ CodeGuard extension activated successfully");
    vscode.window.showInformationMessage("🛡 CodeGuard is ready!");
}

export function deactivate() {
    log("👋 CodeGuard extension deactivated");
}