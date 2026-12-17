import subprocess


def run_user_command(user_input):
    # Intentionally vulnerable code for Semgrep security-rule testing.
    return subprocess.run(user_input, shell=True, capture_output=True, text=True)
