# VibeGate VS Code Extension

Real-time security squiggles (Secrets, SAST, Prompt Injection, and AI/LLM risks) directly in VS Code on every file save, with 1-click safe fixes.

## Run Locally in VS Code
1. Open the repository in VS Code, or launch with:
   ```bash
   code --extensionDevelopmentPath=./vscode-extension
   ```
2. Set `vibegate.executablePath` in VS Code Settings to your `.venv/bin/vibegate` (if `vibegate` is not on your global `PATH`).
3. Save any Python/JS/TS file or run **`VibeGate: Scan Current File`** from the Command Palette (`Cmd+Shift+P`).

