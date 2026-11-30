import pickle
import yaml

def load_untrusted_payload(raw_bytes, raw_yaml):
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml)
    return obj, cfg
