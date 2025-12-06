#!/bin/bash

# Network Security Scanner - Global Setup Script

echo "🔒 Network Security Scanner - Setup"
echo "===================================="
echo ""

# Check Python version
echo "Checking Python version..."
python3 --version

if [ $? -ne 0 ]; then
    echo "❌ Python 3 is not installed. Please install Python 3.8 or higher."
    exit 1
fi

# Check if Nmap is installed
echo ""
echo "Checking for Nmap..."
if ! command -v nmap &> /dev/null; then
    echo "⚠️  Nmap is not installed."
    echo "Installing Nmap and Python GUI support..."
    
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        sudo apt-get update
        sudo apt-get install -y nmap python3-tk
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        brew install nmap
        brew install python-tk
    else
        echo "❌ Please install Nmap and python3-tk manually for your system."
        exit 1
    fi
else
    echo "✓ Nmap is installed"
    
    # Check for tkinter
    echo "Checking for Python GUI support (tkinter)..."
    python3 -c "import tkinter" 2>/dev/null
    if [ $? -ne 0 ]; then
        echo "⚠️  Installing Python GUI support..."
        if [[ "$OSTYPE" == "linux-gnu"* ]]; then
            sudo apt-get install -y python3-tk
        fi
    else
        echo "✓ Python GUI support installed"
    fi
fi

# Install dependencies globally
echo ""
echo "Installing Python dependencies globally..."
pip3 install --break-system-packages -r requirements.txt

if [ $? -ne 0 ]; then
    echo "❌ Failed to install dependencies"
    exit 1
fi

echo ""
echo "✓ Installation complete!"
echo ""
echo "To use the scanner:"
echo "  GUI Mode: python3 gui.py"
echo "  CLI Mode: python3 main.py --target <target> --profile quick"
echo ""
echo "⚠️  Remember: Only scan networks you own or have permission to test!"

