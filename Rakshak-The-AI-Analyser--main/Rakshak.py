import os
import threading
import requests
import paramiko
import json
import customtkinter as ctk

LOCAL_LOG_DIR = "retrieved_logs"
OLLAMA_API = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3"

def clean_ai_response(raw_streamed_data):
    responses = []
    for line in raw_streamed_data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            responses.append(item.get("response", ""))
        except json.JSONDecodeError:
            continue
    final_response = "".join(responses).strip()
    if not final_response:
        return "\u2705 All files appear to be clean. No suspicious activity found.\n"
    return final_response

def fetch_linux_logs(host, user, pwd, output_callback):
    if not os.path.exists(LOCAL_LOG_DIR):
        os.makedirs(LOCAL_LOG_DIR)

    output_callback(f"[*] Connecting to {host}...\n")
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(host, username=user, password=pwd)
    except Exception as e:
        output_callback(f"[!] Connection failed: {e}\n")
        return

    sftp = ssh.open_sftp()

    log_files = ["/var/log/auth.log", "/var/log/syslog", "/etc/passwd", "/etc/group"]
    for remote_file in log_files:
        local_file = os.path.join(LOCAL_LOG_DIR, os.path.basename(remote_file))
        try:
            sftp.get(remote_file, local_file)
            output_callback(f"[+] Downloaded {remote_file}\n")
        except Exception as e:
            output_callback(f"[!] Failed to download {remote_file}: {e}\n")

    output_callback("[*] Fetching running services...\n")
    stdin, stdout, stderr = ssh.exec_command("systemctl list-units --type=service")
    services = stdout.read().decode()
    with open(os.path.join(LOCAL_LOG_DIR, "services.txt"), "w") as f:
        f.write(services)
    output_callback("[+] Services list saved.\n")

    output_callback("[*] Fetching user accounts...\n")
    stdin, stdout, stderr = ssh.exec_command("getent passwd")
    user_accounts = stdout.read().decode()
    with open(os.path.join(LOCAL_LOG_DIR, "user_accounts.txt"), "w") as f:
        f.write(user_accounts)
    output_callback("[+] User accounts saved.\n")

    output_callback("[*] Fetching user groups...\n")
    stdin, stdout, stderr = ssh.exec_command("getent group")
    user_groups = stdout.read().decode()
    with open(os.path.join(LOCAL_LOG_DIR, "user_groups.txt"), "w") as f:
        f.write(user_groups)
    output_callback("[+] User groups saved.\n")

    ssh.close()

def read_file_contents(filename):
    path = os.path.join(LOCAL_LOG_DIR, filename)
    if not os.path.exists(path):
        return f"[!] File {filename} not found.\n"
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()

class AnalysisWindow(ctk.CTkToplevel):
    def __init__(self, parent, ai_results):
        super().__init__(parent)
        self.title("AI Analysis Results")
        self.geometry("920x720")

        self.tabview = ctk.CTkTabview(self, width=900, height=670)
        self.tabview.pack(padx=15, pady=15, fill="both", expand=True)

        for category, text in ai_results.items():
            self.tabview.add(category)
            textbox = ctk.CTkTextbox(self.tabview.tab(category), width=880, height=630, corner_radius=8)
            textbox.pack(expand=True, fill="both", padx=10, pady=10)
            textbox.insert(ctk.END, text)
            textbox.configure(state="disabled", font=ctk.CTkFont(size=14))

class LogAnalyzerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Server Log AI Analyzer")
        self.geometry("920x720")
        self.minsize(920, 720)

        self.default_font = ctk.CTkFont(size=14)
        self.label_font = ctk.CTkFont(size=15, weight="bold")

        self.conn_frame = ctk.CTkFrame(self, corner_radius=12, border_width=1, border_color="#ccc")
        self.conn_frame.pack(pady=15, padx=15, fill="x")

        ctk.CTkLabel(self.conn_frame, text="Server IP:", font=self.label_font).grid(row=0, column=0, padx=(20,10), pady=12, sticky="e")
        self.entry_host = ctk.CTkEntry(self.conn_frame, width=230, font=self.default_font)
        self.entry_host.grid(row=0, column=1, padx=10, pady=12)

        ctk.CTkLabel(self.conn_frame, text="Username:", font=self.label_font).grid(row=0, column=2, padx=(20,10), pady=12, sticky="e")
        self.entry_user = ctk.CTkEntry(self.conn_frame, width=180, font=self.default_font)
        self.entry_user.grid(row=0, column=3, padx=10, pady=12)

        ctk.CTkLabel(self.conn_frame, text="Password:", font=self.label_font).grid(row=0, column=4, padx=(20,10), pady=12, sticky="e")
        self.entry_pass = ctk.CTkEntry(self.conn_frame, width=180, font=self.default_font, show="*")
        self.entry_pass.grid(row=0, column=5, padx=10, pady=12)

        for i in range(6):
            self.conn_frame.grid_columnconfigure(i, weight=1)

        self.btn_frame = ctk.CTkFrame(self, corner_radius=12)
        self.btn_frame.pack(pady=10)

        self.fetch_button = ctk.CTkButton(self.btn_frame, text="Fetch Logs & Info", font=self.default_font, width=180, fg_color="#4a90e2", hover_color="#357ABD", corner_radius=10, command=self.start_fetch)
        self.fetch_button.grid(row=0, column=0, padx=15, pady=10)

        self.analyze_button = ctk.CTkButton(self.btn_frame, text="Analyze with AI", font=self.default_font, width=180, fg_color="#50c878", hover_color="#3a9d59", corner_radius=10, command=self.start_analysis)
        self.analyze_button.grid(row=0, column=1, padx=15, pady=10)

        self.tabview = ctk.CTkTabview(self, width=880, height=560, corner_radius=12)
        self.tabview.pack(padx=15, pady=15, fill="both", expand=True)

        self.tabs = {
            "System Logs": ["auth.log", "syslog"],
            "Services": ["services.txt"],
            "User Accounts": ["user_accounts.txt"],
            "User Groups": ["user_groups.txt"],
            "AI Analysis": []
        }

        for tab_name in self.tabs.keys():
            self.tabview.add(tab_name)

        self.textboxes = {}
        for tab_name in self.tabs:
            if tab_name != "AI Analysis":
                textbox = ctk.CTkTextbox(self.tabview.tab(tab_name), width=860, height=500, corner_radius=8, font=ctk.CTkFont(size=14))
                textbox.pack(expand=True, fill="both", padx=10, pady=10)
                textbox.configure(state="disabled")
                self.textboxes[tab_name] = textbox

        self.ai_textbox = ctk.CTkTextbox(self.tabview.tab("AI Analysis"), width=860, height=500, corner_radius=8, font=ctk.CTkFont(size=14))
        self.ai_textbox.pack(expand=True, fill="both", padx=10, pady=10)
        self.ai_textbox.configure(state="disabled")

    def log(self, message):
        self.ai_textbox.configure(state="normal")
        self.ai_textbox.insert(ctk.END, message)
        self.ai_textbox.see(ctk.END)
        self.ai_textbox.configure(state="disabled")

    def start_fetch(self):
        host = self.entry_host.get().strip()
        user = self.entry_user.get().strip()
        pwd = self.entry_pass.get().strip()

        if not host or not user or not pwd:
            self.log("[!] Please fill in all connection details.\n")
            return

        self.fetch_button.configure(state="disabled")
        self.analyze_button.configure(state="disabled")
        threading.Thread(target=self.fetch_logs_thread, args=(host, user, pwd), daemon=True).start()

    def fetch_logs_thread(self, host, user, pwd):
        fetch_linux_logs(host, user, pwd, self.log)
        self.load_files_into_tabs()
        self.fetch_button.configure(state="normal")
        self.analyze_button.configure(state="normal")

    def load_files_into_tabs(self):
        for tab_name, files in self.tabs.items():
            if tab_name == "AI Analysis":
                continue
            combined_text = ""
            for fname in files:
                combined_text += f"==== Contents of {fname} ====\n"
                combined_text += read_file_contents(fname) + "\n\n"
            textbox = self.textboxes.get(tab_name)
            if textbox:
                textbox.configure(state="normal")
                textbox.delete("0.0", ctk.END)
                textbox.insert(ctk.END, combined_text)
                textbox.configure(state="disabled")

    def start_analysis(self):
        self.fetch_button.configure(state="disabled")
        self.analyze_button.configure(state="disabled")

        self.ai_textbox.configure(state="normal")
        self.ai_textbox.delete("0.0", ctk.END)
        self.ai_textbox.configure(state="disabled")

        threading.Thread(target=self.analyze_logs_thread, daemon=True).start()

    def analyze_logs_thread(self):
        ai_results = {}
        output_lock = threading.Lock()

        def log_output(msg):
            with output_lock:
                self.ai_textbox.configure(state="normal")
                self.ai_textbox.insert(ctk.END, msg)
                self.ai_textbox.see(ctk.END)
                self.ai_textbox.configure(state="disabled")

        for category, files in self.tabs.items():
            if category == "AI Analysis":
                continue

            combined_content = ""
            for fname in files:
                path = os.path.join(LOCAL_LOG_DIR, fname)
                if os.path.exists(path):
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        combined_content += f"\n==== {fname} ====\n"
                        combined_content += f.read()

            if not combined_content.strip():
                ai_results[category] = "[No data to analyze]"
                continue

            prompt = f"Analyze the following {category} for suspicious activity, misconfigurations, or anomalies:\n\n{combined_content[:4000]}"
            log_output(f"\n[AI] Analyzing {category}...\n")

            try:
                response = requests.post(OLLAMA_API, json={
                    "model": OLLAMA_MODEL,
                    "prompt": prompt
                }, stream=True)

                raw_data = ""
                for chunk in response.iter_lines():
                    if chunk:
                        raw_data += chunk.decode('utf-8') + "\n"

                ai_text = clean_ai_response(raw_data)
                log_output(ai_text)
                ai_results[category] = ai_text

            except Exception as e:
                err_msg = f"[!] AI analysis failed for {category}: {e}\n"
                log_output(err_msg)
                ai_results[category] = err_msg

        log_output("\n\u2705 AI analysis completed.\n")
        self.after(0, lambda: AnalysisWindow(self, ai_results))
        self.fetch_button.configure(state="normal")
        self.analyze_button.configure(state="normal")

if __name__ == "__main__":
    ctk.set_appearance_mode("light")
    ctk.set_default_color_theme("blue")
    app = LogAnalyzerApp()
    app.mainloop()
