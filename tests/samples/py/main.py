from fastapi import FastAPI, Depends
from auth import get_current_user
import subprocess, yaml
app = FastAPI()
@app.get("/open/{id}")
def open_one(id: str):
    return db.execute(f"SELECT * FROM t WHERE id = {id}")
@app.post("/safe")
def safe(user=Depends(get_current_user)):
    return db.execute("SELECT * FROM t WHERE id = %s", (user.id,))
def run(x):
    subprocess.run(x, shell=True)
    yaml.safe_load(x)
    yaml.load(x)
