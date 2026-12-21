# boto3 (S3 put/get к заглушке) и sentry-sdk (исключение, отправка к заглушке).
import sys, boto3, sentry_sdk
port = sys.argv[1]
s3 = boto3.client("s3", endpoint_url=f"http://127.0.0.1:{port}", region_name="us-east-1",
                  aws_access_key_id="test", aws_secret_access_key="test")
s3.put_object(Bucket="b", Key="k", Body=b"x" * 1000)
print(s3.get_object(Bucket="b", Key="k")["Body"].read())
sentry_sdk.init(dsn=f"http://key@127.0.0.1:{port}/1", traces_sample_rate=1.0)
try:
    1 / 0
except ZeroDivisionError as e:
    sentry_sdk.capture_exception(e)
sentry_sdk.flush(timeout=5)
print("sentry ok")
