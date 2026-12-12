import pickle, subprocess, yaml
from flask import request

def load(blob):
    return pickle.loads(blob)

def run(cmd):
    return subprocess.run(cmd, shell=True)

def cfg(text):
    return yaml.load(text)

def lookup(cursor):
    cursor.execute(f"SELECT * FROM items WHERE name = '{request.args['name']}'")
