import boto3
import csv

# Connect to AWS S3
s3 = boto3.client('s3')

# Get all buckets
response = s3.list_buckets()

# Store results for CSV
results = []

print("\n=== S3 Security Scan ===")

for bucket in response["Buckets"]:

    bucket_name = bucket["Name"]
    score = 0

    print(f"\nBucket: {bucket_name}")

    # -------------------------
    # Public Access Check
    # -------------------------
    try:
        s3.get_public_access_block(
            Bucket=bucket_name
        )

        public_status = "PRIVATE"
        print("Public Access : PRIVATE")
        score += 1

    except:
        public_status = "PUBLIC"
        print("Public Access : PUBLIC")

    # -------------------------
    # Versioning Check
    # -------------------------
    try:
        versioning = s3.get_bucket_versioning(
            Bucket=bucket_name
        )

        if versioning.get("Status") == "Enabled":
            versioning_status = "ENABLED"
            print("Versioning    : ENABLED")
            score += 1
        else:
            versioning_status = "DISABLED"
            print("Versioning    : DISABLED")

    except:
        versioning_status = "DISABLED"
        print("Versioning    : DISABLED")

    # -------------------------
    # Encryption Check
    # -------------------------
    try:
        s3.get_bucket_encryption(
            Bucket=bucket_name
        )

        encryption_status = "ENABLED"
        print("Encryption    : ENABLED")
        score += 1

    except:
        encryption_status = "DISABLED"
        print("Encryption    : DISABLED")

    # -------------------------
    # Compliance Score
    # -------------------------
    compliance_score = (score / 3) * 100

    print(f"Compliance Score : {compliance_score:.0f}%")

    # Store result for CSV
    results.append([
        bucket_name,
        public_status,
        versioning_status,
        encryption_status,
        f"{compliance_score:.0f}%"
    ])

# -------------------------
# Generate CSV Report
# -------------------------
with open("compliance_report.csv", "w", newline="") as file:
    writer = csv.writer(file)

    writer.writerow([
        "Bucket",
        "Public Access",
        "Versioning",
        "Encryption",
        "Compliance Score"
    ])

    writer.writerows(results)

print("\nReport saved as compliance_report.csv")