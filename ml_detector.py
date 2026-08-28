import sqlite3

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


DATABASE_NAME = "os_sentinel.db"

MINIMUM_SAMPLES = 20
MAX_TRAINING_SAMPLES = 300


# =========================================================
# GET TRAINING DATA
# =========================================================

def get_training_data(
    process_name,
    limit=MAX_TRAINING_SAMPLES
):

    connection = sqlite3.connect(
        DATABASE_NAME
    )

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            cpu_percent,
            ram_mb
        FROM process_history
        WHERE process_name = ?
        ORDER BY id DESC
        LIMIT ?
    """, (
        process_name,
        limit
    ))

    data = cursor.fetchall()

    connection.close()

    # Oldest → newest
    data.reverse()

    return data


# =========================================================
# DETECT ANOMALY
# =========================================================

def detect_anomaly(
    process_name,
    current_cpu,
    current_ram
):

    # -----------------------------------------------------
    # GET HISTORY
    # -----------------------------------------------------

    history = get_training_data(
        process_name
    )

    sample_count = len(history)

    # -----------------------------------------------------
    # LEARNING STAGE
    # -----------------------------------------------------

    if sample_count < MINIMUM_SAMPLES:

        return {
            "status": "LEARNING",
            "is_anomaly": False,
            "score": 0.0,
            "samples": sample_count
        }

    # -----------------------------------------------------
    # TRAINING DATA
    # -----------------------------------------------------

    training_data = [
        [
            float(cpu),
            float(ram)
        ]
        for cpu, ram in history
    ]

    # -----------------------------------------------------
    # SCALE FEATURES
    # -----------------------------------------------------

    scaler = StandardScaler()

    scaled_training_data = (
        scaler.fit_transform(
            training_data
        )
    )

    # -----------------------------------------------------
    # TRAIN ISOLATION FOREST
    # -----------------------------------------------------

    model = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42
    )

    model.fit(
        scaled_training_data
    )

    # -----------------------------------------------------
    # CURRENT OBSERVATION
    # -----------------------------------------------------

    current_data = [[
        float(current_cpu),
        float(current_ram)
    ]]

    scaled_current_data = (
        scaler.transform(
            current_data
        )
    )

    # -----------------------------------------------------
    # PREDICTION
    # -----------------------------------------------------

    prediction = model.predict(
        scaled_current_data
    )[0]

    decision_value = model.decision_function(
        scaled_current_data
    )[0]

    # -----------------------------------------------------
    # RESULT
    # -----------------------------------------------------

    is_anomaly = (
        prediction == -1
    )

    if is_anomaly:

        status = "ANOMALY"

    else:

        status = "NORMAL"

    # -----------------------------------------------------
    # ML SCORE
    # -----------------------------------------------------

    # Isolation Forest decision values are centered
    # around normal/abnormal separation.
    #
    # Convert the result into a simple 0-100 score.

    ml_score = (
        50 - (decision_value * 100)
    )

    ml_score = max(
        0,
        min(
            100,
            ml_score
        )
    )

    return {
        "status": status,
        "is_anomaly": is_anomaly,
        "score": ml_score,
        "samples": sample_count
    }


# =========================================================
# TEST
# =========================================================

if __name__ == "__main__":

    process_name = "chrome.exe"

    result = detect_anomaly(
        process_name,
        current_cpu=50.0,
        current_ram=500.0
    )

    print(
        "================================"
    )

    print(
        "OS SENTINEL ML DETECTOR"
    )

    print(
        "================================"
    )

    print(
        "Process:",
        process_name
    )

    print(
        "ML Status:",
        result["status"]
    )

    print(
        "ML Score:",
        f'{result["score"]:.1f}/100'
    )

    print(
        "Training Samples:",
        result["samples"]
    )

    print(
        "================================"
    )