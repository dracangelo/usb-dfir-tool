#!/usr/bin/env python3
"""
Example Usage and Testing Script for USB Forensic Toolkit
This script demonstrates how to use the toolkit programmatically
"""

import subprocess
import sys
import os
from pathlib import Path


def check_dependencies():
    """Check if required packages are installed"""
    print("Checking dependencies...")
    
    try:
        import psutil
        print("✓ psutil installed")
    except ImportError:
        print("✗ psutil not installed")
        print("  Install with: pip install psutil --break-system-packages")
        return False
    
    try:
        import watchdog
        print("✓ watchdog installed")
    except ImportError:
        print("✗ watchdog not installed")
        print("  Install with: pip install watchdog --break-system-packages")
        return False
    
    return True


def check_permissions():
    """Check if running with appropriate permissions"""
    if sys.platform.startswith('linux'):
        if os.geteuid() != 0:
            print("\n⚠ Warning: Not running with root privileges")
            print("  Some features may not work correctly")
            print(f"  Run with: sudo python3 {sys.argv[0]}")
            return False
        else:
            print("✓ Running with root privileges")
    return True


def install_dependencies():
    """Install required dependencies"""
    print("\nInstalling dependencies...")
    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", 
            "-r", "requirements.txt", "--break-system-packages"
        ])
        print("✓ Dependencies installed successfully")
        return True
    except subprocess.CalledProcessError:
        print("✗ Failed to install dependencies")
        return False


def run_toolkit():
    """Run the USB forensic toolkit"""
    print("\n" + "="*80)
    print("STARTING USB FORENSIC TOOLKIT")
    print("="*80)
    print("\nThe toolkit will:")
    print("  1. Monitor for USB device insertion/removal")
    print("  2. Track all file operations (create, modify, delete, move)")
    print("  3. Generate detailed logs and reports")
    print("  4. Calculate SHA-256 hashes for files")
    print("\nPress Ctrl+C to stop monitoring and generate a summary report")
    print("="*80 + "\n")
    
    try:
        subprocess.run([sys.executable, "usb_forensic_toolkit.py"])
    except KeyboardInterrupt:
        print("\n\nToolkit stopped by user")


def show_menu():
    """Show interactive menu"""
    print("\n" + "="*80)
    print("USB FORENSIC TOOLKIT - SETUP & USAGE")
    print("="*80)
    print("\n1. Check dependencies")
    print("2. Install dependencies")
    print("3. Run USB forensic toolkit")
    print("4. View README")
    print("5. Exit")
    print("\nSelect an option (1-5): ", end="")


def view_readme():
    """Display README file"""
    readme_path = Path("README.md")
    if readme_path.exists():
        with open(readme_path, 'r') as f:
            print("\n" + "="*80)
            print(f.read())
            print("="*80 + "\n")
    else:
        print("README.md not found")


def main():
    """Main function"""
    if len(sys.argv) > 1 and sys.argv[1] == "--run":
        # Direct run mode
        if not check_dependencies():
            print("\nPlease install dependencies first")
            sys.exit(1)
        check_permissions()
        run_toolkit()
        return
    
    # Interactive mode
    while True:
        show_menu()
        choice = input().strip()
        
        if choice == "1":
            deps_ok = check_dependencies()
            check_permissions()
            if deps_ok:
                print("\n✓ All dependencies are installed")
            else:
                print("\n✗ Missing dependencies - select option 2 to install")
        
        elif choice == "2":
            install_dependencies()
        
        elif choice == "3":
            if not check_dependencies():
                print("\nPlease install dependencies first (option 2)")
                continue
            check_permissions()
            run_toolkit()
        
        elif choice == "4":
            view_readme()
        
        elif choice == "5":
            print("\nGoodbye!")
            break
        
        else:
            print("\nInvalid option. Please select 1-5")


if __name__ == "__main__":
    main()
