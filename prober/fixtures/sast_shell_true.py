import subprocess

def run_user_cmd(cmd):
    return subprocess.run(cmd, shell=True, check=False)
