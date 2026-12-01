import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import json
import base64
import secrets
import string
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


VAULT_FILE = Path.home() / "password_vault.json"
ITERATIONS = 600_000


def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


class PasswordManager:

    def __init__(self, root):
        self.root = root
        self.root.title("Fieldnote | Password Manager")
        self.root.geometry("900x650")
        self.root.minsize(750, 550)
        self.root.configure(bg="#FAFAFA")

        self.key = None
        self.entries = []

        self.setup_style()
        self.show_login()

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#FFFFFF",
            foreground="#111111",
            fieldbackground="#FFFFFF",
            rowheight=35,
            borderwidth=0
        )

        style.configure(
            "Treeview.Heading",
            background="#F1F5F9",
            foreground="#111111",
            font=("Arial", 10, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", "#DCE9E2")],
            foreground=[("selected", "#111111")]
        )

    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def show_login(self):
        self.clear_window()

        frame = tk.Frame(self.root, bg="#FAFAFA")
        frame.pack(expand=True)

        tk.Label(
            frame,
            text="FIELDNOTE",
            font=("Georgia", 27, "bold"),
            bg="#FAFAFA",
            fg="#111111"
        ).pack(pady=(0, 8))

        tk.Label(
            frame,
            text="PRIVATE PASSWORD VAULT",
            font=("Arial", 9),
            bg="#FAFAFA",
            fg="#64748B"
        ).pack(pady=(0, 35))

        if VAULT_FILE.exists():
            heading = "Welcome back"
            description = "Enter your master password to unlock your vault"
            button_text = "UNLOCK VAULT"
        else:
            heading = "Create your vault"
            description = "Choose a strong master password"
            button_text = "CREATE VAULT"

        tk.Label(
            frame,
            text=heading,
            font=("Georgia", 19),
            bg="#FAFAFA",
            fg="#111111"
        ).pack(pady=8)

        tk.Label(
            frame,
            text=description,
            font=("Arial", 10),
            bg="#FAFAFA",
            fg="#64748B"
        ).pack(pady=(0, 20))

        self.master_entry = tk.Entry(
            frame,
            width=35,
            show="*",
            font=("Arial", 12),
            relief="solid",
            bd=1
        )
        self.master_entry.pack(ipady=9, pady=8)
        self.master_entry.focus()

        tk.Button(
            frame,
            text=button_text,
            command=self.unlock,
            bg="#1F4D3A",
            fg="white",
            activebackground="#163A2B",
            activeforeground="white",
            font=("Arial", 10, "bold"),
            relief="flat",
            cursor="hand2",
            width=30
        ).pack(ipady=10, pady=15)

        self.root.bind("<Return>", lambda event: self.unlock())

    def unlock(self):
        password = self.master_entry.get()

        if len(password) < 8:
            messagebox.showerror(
                "Password error",
                "Your master password must contain at least 8 characters."
            )
            return

        if not VAULT_FILE.exists():
            confirm = simpledialog.askstring(
                "Confirm password",
                "Enter your master password again:",
                show="*",
                parent=self.root
            )

            if confirm is None:
                return

            if password != confirm:
                messagebox.showerror(
                    "Error",
                    "The passwords do not match."
                )
                return

            salt = secrets.token_bytes(16)
            self.key = derive_key(password, salt)
            self.entries = []

            try:
                self.save_vault(salt)
                self.show_main()
            except Exception as error:
                self.key = None
                messagebox.showerror("Error", str(error))

            return

        try:
            with open(VAULT_FILE, "r", encoding="utf-8") as file:
                vault = json.load(file)

            salt = bytes.fromhex(vault["salt"])
            self.key = derive_key(password, salt)

            cipher = Fernet(self.key)
            decrypted = cipher.decrypt(
                vault["data"].encode("utf-8")
            )

            self.entries = json.loads(decrypted.decode("utf-8"))
            self.show_main()

        except InvalidToken:
            self.key = None
            messagebox.showerror(
                "Incorrect password",
                "Your master password is incorrect."
            )

        except (
            ValueError,
            KeyError,
            TypeError,
            json.JSONDecodeError,
            OSError
        ):
            self.key = None
            messagebox.showerror(
                "Error",
                "Could not open the vault. The vault file may be damaged."
            )

    def save_vault(self, salt=None):
        if salt is None:
            with open(VAULT_FILE, "r", encoding="utf-8") as file:
                old_vault = json.load(file)

            salt = bytes.fromhex(old_vault["salt"])

        cipher = Fernet(self.key)

        encrypted = cipher.encrypt(
            json.dumps(self.entries).encode("utf-8")
        )

        vault = {
            "salt": salt.hex(),
            "data": encrypted.decode("utf-8")
        }

        temp_file = VAULT_FILE.with_suffix(".tmp")

        with open(temp_file, "w", encoding="utf-8") as file:
            json.dump(vault, file)

        temp_file.replace(VAULT_FILE)

    def show_main(self):
        self.root.unbind("<Return>")
        self.clear_window()

        header = tk.Frame(self.root, bg="#FAFAFA")
        header.pack(fill="x", padx=30, pady=25)

        tk.Label(
            header,
            text="FIELDNOTE",
            font=("Georgia", 23, "bold"),
            bg="#FAFAFA",
            fg="#111111"
        ).pack(side="left")

        tk.Button(
            header,
            text="LOCK VAULT",
            command=self.lock,
            bg="#FFFFFF",
            fg="#1F4D3A",
            relief="solid",
            bd=1,
            cursor="hand2"
        ).pack(side="right", ipadx=12, ipady=6)

        tk.Button(
            header,
            text="CHANGE MASTER PASSWORD",
            command=self.change_master_password,
            bg="#FFFFFF",
            fg="#1F4D3A",
            relief="solid",
            bd=1,
            cursor="hand2"
        ).pack(side="right", padx=10, ipadx=10, ipady=6)

        tk.Label(
            self.root,
            text="Your passwords",
            font=("Georgia", 20),
            bg="#FAFAFA",
            fg="#111111"
        ).pack(anchor="w", padx=30, pady=(10, 5))

        tk.Label(
            self.root,
            text="Securely stored on this device",
            font=("Arial", 10),
            bg="#FAFAFA",
            fg="#64748B"
        ).pack(anchor="w", padx=30, pady=(0, 20))

        search_frame = tk.Frame(self.root, bg="#FAFAFA")
        search_frame.pack(fill="x", padx=30, pady=5)

        self.search_entry = tk.Entry(
            search_frame,
            font=("Arial", 11),
            relief="solid",
            bd=1
        )
        self.search_entry.pack(
            side="left",
            fill="x",
            expand=True,
            ipady=8
        )

        self.search_entry.bind(
            "<KeyRelease>",
            lambda event: self.refresh()
        )

        tk.Button(
            search_frame,
            text="SEARCH",
            command=self.refresh,
            bg="#FFFFFF",
            fg="#111111",
            relief="solid",
            bd=1,
            cursor="hand2"
        ).pack(side="left", padx=8, ipadx=12, ipady=5)

        table_frame = tk.Frame(self.root, bg="#FAFAFA")
        table_frame.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=15
        )

        self.tree = ttk.Treeview(
            table_frame,
            columns=("website", "username"),
            show="headings",
            selectmode="browse"
        )

        self.tree.heading("website", text="WEBSITE / SERVICE")
        self.tree.heading("username", text="USERNAME")

        self.tree.column("website", width=350)
        self.tree.column("username", width=300)

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.tree.yview
        )

        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        buttons = tk.Frame(self.root, bg="#FAFAFA")
        buttons.pack(fill="x", padx=30, pady=(0, 25))

        button_style = {
            "font": ("Arial", 9, "bold"),
            "relief": "flat",
            "cursor": "hand2",
            "padx": 15,
            "pady": 10
        }

        tk.Button(
            buttons,
            text="+ ADD",
            command=self.add_entry,
            bg="#1F4D3A",
            fg="white",
            **button_style
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            buttons,
            text="EDIT",
            command=self.edit_entry,
            bg="#E2E8F0",
            fg="#111111",
            **button_style
        ).pack(side="left", padx=5)

        tk.Button(
            buttons,
            text="VIEW",
            command=self.view_entry,
            bg="#E2E8F0",
            fg="#111111",
            **button_style
        ).pack(side="left", padx=5)

        tk.Button(
            buttons,
            text="COPY PASSWORD",
            command=self.copy_password,
            bg="#E2E8F0",
            fg="#111111",
            **button_style
        ).pack(side="left", padx=5)

        tk.Button(
            buttons,
            text="DELETE",
            command=self.delete_entry,
            bg="#FEE2E2",
            fg="#991B1B",
            **button_style
        ).pack(side="right", padx=5)

        tk.Button(
            buttons,
            text="GENERATE",
            command=self.generate,
            bg="#FFFFFF",
            fg="#1F4D3A",
            **button_style
        ).pack(side="right", padx=5)

        self.refresh()

    def refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        search = self.search_entry.get().lower()

        for index, entry in enumerate(self.entries):
            website = entry.get("website", "")
            username = entry.get("username", "")

            if (
                search in website.lower()
                or search in username.lower()
            ):
                self.tree.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(website, username)
                )

    def selected_index(self):
        selection = self.tree.selection()

        if not selection:
            messagebox.showwarning(
                "Select an entry",
                "Please select a password entry first."
            )
            return None

        return int(selection[0])

    def entry_dialog(self, title, entry=None):
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.geometry("480x560")
        dialog.minsize(480, 560)
        dialog.configure(bg="#FAFAFA")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        dialog.grab_set()

        tk.Label(
            dialog,
            text=title,
            font=("Georgia", 21),
            bg="#FAFAFA",
            fg="#111111"
        ).pack(pady=20)

        fields = {}

        field_names = [
            ("website", "Website / Service"),
            ("username", "Username / Email"),
            ("password", "Password"),
            ("notes", "Notes")
        ]

        for key, label in field_names:
            tk.Label(
                dialog,
                text=label,
                font=("Arial", 10, "bold"),
                bg="#FAFAFA",
                fg="#64748B"
            ).pack(anchor="w", padx=35, pady=(10, 4))

            field = tk.Entry(
                dialog,
                font=("Arial", 12),
                relief="solid",
                bd=1
            )

            field.pack(
                fill="x",
                padx=35,
                ipady=9
            )

            if entry:
                field.insert(0, entry.get(key, ""))

            if key == "password":
                field.config(show="*")

            fields[key] = field

        result = {"saved": False}

        def save():
            website = fields["website"].get().strip()
            username = fields["username"].get().strip()
            password = fields["password"].get()

            if not website or not username or not password:
                messagebox.showerror(
                    "Missing information",
                    "Website, username and password are required.",
                    parent=dialog
                )
                return

            result["entry"] = {
                "website": website,
                "username": username,
                "password": password,
                "notes": fields["notes"].get()
            }

            result["saved"] = True
            dialog.destroy()

        tk.Button(
            dialog,
            text="SAVE PASSWORD",
            command=save,
            bg="#1F4D3A",
            fg="white",
            font=("Arial", 12, "bold"),
            relief="flat",
            cursor="hand2"
        ).pack(
            fill="x",
            padx=35,
            pady=25,
            ipady=12
        )

        dialog.wait_window()
        return result

    def add_entry(self):
        result = self.entry_dialog("Add new password")

        if result["saved"]:
            self.entries.append(result["entry"])
            self.save_vault()
            self.refresh()

    def edit_entry(self):
        index = self.selected_index()

        if index is None:
            return

        result = self.entry_dialog(
            "Edit password",
            self.entries[index]
        )

        if result["saved"]:
            self.entries[index] = result["entry"]
            self.save_vault()
            self.refresh()

    def view_entry(self):
        index = self.selected_index()

        if index is None:
            return

        entry = self.entries[index]

        details = (
            f"Website: {entry.get('website', '')}\n\n"
            f"Username: {entry.get('username', '')}\n\n"
            f"Password: {entry.get('password', '')}\n\n"
            f"Notes: {entry.get('notes', '')}"
        )

        messagebox.showinfo("Password details", details)

    def copy_password(self):
        index = self.selected_index()

        if index is None:
            return

        password = self.entries[index].get("password", "")

        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.root.update()

        messagebox.showinfo(
            "Copied",
            "Password copied to clipboard."
        )

    def delete_entry(self):
        index = self.selected_index()

        if index is None:
            return

        confirm = messagebox.askyesno(
            "Delete entry",
            "Are you sure you want to delete this password?"
        )

        if confirm:
            del self.entries[index]
            self.save_vault()
            self.refresh()

    def generate(self):
        characters = string.ascii_letters + string.digits + "!@#$%^&*"

        password = "".join(
            secrets.choice(characters)
            for _ in range(18)
        )

        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.root.update()

        messagebox.showinfo(
            "Generated password",
            f"Generated password:\n\n{password}\n\n"
            "It has also been copied to your clipboard."
        )

    def change_master_password(self):
        new_password = simpledialog.askstring(
            "Change Master Password",
            "Enter your new master password:",
            show="*",
            parent=self.root
        )

        if new_password is None:
            return

        if len(new_password) < 8:
            messagebox.showerror(
                "Password too short",
                "Use at least 8 characters."
            )
            return

        confirm_password = simpledialog.askstring(
            "Confirm Password",
            "Enter your new master password again:",
            show="*",
            parent=self.root
        )

        if confirm_password is None:
            return

        if new_password != confirm_password:
            messagebox.showerror(
                "Password mismatch",
                "The passwords do not match."
            )
            return

        old_key = self.key
        new_salt = secrets.token_bytes(16)
        new_key = derive_key(new_password, new_salt)

        try:
            self.key = new_key
            self.save_vault(new_salt)

            messagebox.showinfo(
                "Success",
                "Your master password has been changed."
            )

        except Exception as error:
            self.key = old_key

            messagebox.showerror(
                "Error",
                f"Could not change password: {error}"
            )

    def lock(self):
        self.key = None
        self.entries = []
        self.show_login()


if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordManager(root)
    root.mainloop()
