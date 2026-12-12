from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from evaluator import run_evaluation

if __name__ == "__main__":
    summary,_=run_evaluation()
    for row in summary: print(row)
