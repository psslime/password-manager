# Fieldnote password manager

A simple desktop app for storing, organizing, and generating passwords in an encrypted local vault.

# Description

Fieldnote password manager helps users manage website login details in one place. Users can add, edit, search, view, copy, and delete saved passwords, generate random passwords, and change their master password. Password entries are encrypted and stored locally on the computer. The python prrogram is designed as a beginner friendly python project and is not an audited password manager, so avoid storing important real passwords in it.

# Screenshot

<img width="1167" height="616" alt="Screenshot 2026-12-01 135347" src="https://github.com/user-attachments/assets/774e2326-31f0-4b50-99cf-893fd36d8afd" />


# Getting Started

# Dependencies

Windows 10 or windows 11,
python 3,
The cryptography Python library,
tkinter included with most standard windows python installations

# Installation

1. Open the project’s GitHub repository
2. Select code then download ZIP
3. Extract the ZIP file
4. Open the extracted project folder in vs code
5. Open the vs code terminal and install the required library:

powershell:
py -m pip install cryptography

# Executing program

1. Open the project folder in vs code.
2. Open the terminal.
3. Run:

powershell:
py main.py

4. Create a master password when starting the app for the first time.
5. Use the program to add and manage password entries.

The encrypted vault is stored locally in the user’s home folder as 'password_vault.json'. Keep a secure backup of this file and do not upload it to a public github repository.

# Help

- If cryptography is missing, run py -m pip install cryptography in the terminal.
- If py is not recognized, install python and make sure it is added to PATH.
- If the vault does not unlock, check that you entered the correct master password.
- If using the vault on another computer, transfer the vault file securely as well as the program. The original master password is needed to unlock that vault.

# License

No license has been selected for this project yet.
