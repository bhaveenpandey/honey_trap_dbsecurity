import pandas as pd
from sklearn.ensemble import RandomForestClassifier

def extract_features(sql_text, return_code):
    sql = str(sql_text).upper()
    
    # Feature 1: Recon Activity
    recon = 1 if any(x in sql for x in ['USER_TABLES', 'ALL_TABLES', 'DBA_']) else 0
    
    # Feature 2: Honey Table Access
    honey = 1 if 'SENSITIVE_SALARIES' in sql else 0
    
    # Feature 3: Error Detection
    error = 1 if return_code != 0 else 0
    
    return [recon, honey, error]


def train_ids_model():
    training_data = [
        [0, 0, 0, 0],  # Normal
        [1, 0, 0, 0],  # Recon only
        [1, 1, 0, 1],  # Recon + Honey → Intruder
        [0, 1, 0, 1],  # Direct Honey → Intruder
        [0, 0, 1, 0],  # Error only
        [1, 0, 1, 1]   # Failed recon → Suspicious
    ]
    
    df = pd.DataFrame(training_data, columns=['recon', 'honey', 'error', 'label'])
    
    X = df[['recon', 'honey', 'error']]
    y = df['label']
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X, y)
    
    return model