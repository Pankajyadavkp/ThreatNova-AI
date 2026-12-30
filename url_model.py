"""Offline toy classifier. Only derived numbers reach the model."""
from sklearn.linear_model import LogisticRegression
from random import Random

def fit():
    rng=Random(29)
    rows=[];labels=[]
    for i in range(1200):
        risk=i%2
        probs=[.55,.48,.32,.62,.44,.6] if risk else [.09,.08,.015,.12,.06,.15]
        rows.append([int(rng.random()<p) for p in probs])
        labels.append(risk)
    return LogisticRegression().fit(rows,labels)

def assess(model,flags):
    if not isinstance(flags,list) or len(flags)!=6 or any(type(v)!=int or v not in (0,1) for v in flags):
        raise ValueError("Expected six binary URL features.")
    return {"score":round(float(model.predict_proba([flags])[0,1])*100)}
