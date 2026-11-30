import subprocess
import yaml

def safe_ops(raw_yaml):
    cfg = yaml.safe_load(raw_yaml)
    subprocess.run(["echo", "ok"], check=False)
    return cfg
