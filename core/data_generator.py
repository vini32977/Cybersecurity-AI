
import numpy as np
import pandas as pd


def generate_security_data(n=2000, random_state=42):
    np.random.seed(random_state)

    normal_count = int(n * 0.85)
    attack_count = n - normal_count

    normal = pd.DataFrame({
        "failed_logins": np.random.poisson(1, normal_count),
        "login_hour": np.random.randint(7, 19, normal_count),
        "unique_ips": np.random.randint(1, 3, normal_count),
        "bytes_sent": np.random.normal(5000, 1500, normal_count).clip(100, None),
        "connections": np.random.poisson(10, normal_count),
        "duration": np.random.exponential(5, normal_count),
        "label": 0
    })

    attacks = pd.DataFrame({
        "failed_logins": np.random.randint(8, 25, attack_count),
        "login_hour": np.random.choice([0, 1, 2, 3, 4], attack_count),
        "unique_ips": np.random.randint(5, 20, attack_count),
        "bytes_sent": np.random.normal(30000, 10000, attack_count).clip(1000, None),
        "connections": np.random.randint(40, 150, attack_count),
        "duration": np.random.uniform(20, 100, attack_count),
        "label": 1
    })

    data = pd.concat([normal, attacks], ignore_index=True)

    return data.sample(frac=1, random_state=random_state).reset_index(drop=True)


if __name__ == "__main__":
    data = generate_security_data()

    data.to_csv("data/security_events.csv", index=False)

    print("Dataset generated successfully!")
    print(data["label"].value_counts())
    print(data.head())
