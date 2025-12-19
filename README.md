Project Overview
This project involves hardening a deliberately vulnerable Node.js + Express API application by identifying vulnerabilities through dynamic and static analysis, implementing fixes, and verifying remediation through comprehensive testing.

Prerequisites
Node.js (v16 or higher)

npm (Node Package Manager)

Python 3.x (for Semgrep)

Java Runtime Environment (JRE) 8 or higher (for OWASP ZAP)

Git

Installation & Setup
1. Clone and Setup the Application
# Clone the repository
git clone https://github.com/your-username/vuln-node.js-express.js-app.git
cd vuln-node.js-express.js-app

# Install dependencies
npm install

# Create environment file
cp .env.example .env
# Edit .env with your configurations

# Start the application
npm run dev

# The app will run at http://localhost:5000

2. Dynamic Application Security Testing (DAST) with OWASP ZAP

# Using ZAP GUI
1. Open OWASP ZAP
2. Click "Automated Scan"
3. Enter URL: http://localhost:5000
4. Click "Attack"

3. Static Application Security Testing (SAST) with Semgrep
# Using pip (Python package manager)
pip install semgrep
semgrep --version
semgrep --config "p/javascript" --config "p/nodejs" --error

# Run specific custom rule files
semgrep --config semgrep-rules/ssrf.yaml --error
semgrep --config semgrep-rules/SQLI.yaml --error
semgrep --config semgrep-rules/SSTIblind.yaml --error
semgrep --config semgrep-rules/Insecure-Deserialization.yaml --error
