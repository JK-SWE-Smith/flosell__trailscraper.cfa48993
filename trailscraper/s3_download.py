"""Functions to download CloudTrail Logs from S3"""
import concurrent.futures
import datetime
import logging
import os
import threading

import boto3
import pytz

from trailscraper.collection_utils import consume


def _s3_key_prefix(prefix, date, account_id, region):
    return f"{prefix}AWSLogs/{account_id}/CloudTrail/{region}/{date.year}/{date.month:02d}/{date.day:02d}/"

def _s3_key_prefix_for_org_trails(prefix, date, org_id, account_id, region):
    return f"{prefix}AWSLogs/{org_id}/{account_id}/CloudTrail/{region}/{date.year}/{date.month:02d}/{date.day:02d}/"


# pylint: disable=too-many-positional-arguments,too-many-arguments
def _s3_key_prefixes(prefix, org_ids, account_ids, regions, from_date, to_date):
    delta = to_date.astimezone(pytz.utc) - from_date.astimezone(pytz.utc)

    days = [to_date - datetime.timedelta(days=delta_days) for delta_days in range(delta.days + 1)]
    if org_ids:
        return [_s3_key_prefix_for_org_trails(prefix, day, org_id, account_id, region)
                for org_id in org_ids
                for account_id in account_ids
                for day in days
                for region in regions]

    return [_s3_key_prefix(prefix, day, account_id, region)
            for account_id in account_ids
            for day in days
            for region in regions]


def _s3_download_recursive(bucket, prefixes, target_dir, parallelism):
    """Download all files from S3 matching the given prefixes to target_dir"""
    s3_client = boto3.client('s3')

    # Find all keys matching the prefixes
    all_keys = []
    for prefix in prefixes:
        continuation_token = None
        while True:
            kwargs = {
                'Bucket': bucket,
                'Prefix': prefix
            }
            if continuation_token:
                kwargs['ContinuationToken'] = continuation_token

            response = s3_client.list_objects_v2(**kwargs)

            if 'Contents' in response:
                for obj in response['Contents']:
                    all_keys.append(obj['Key'])

            if response.get('IsTruncated', False):
                continuation_token = response['NextContinuationToken']
            else:
                break

    # Download files in parallel
    def download_file(key):
        # Extract the relative path by removing the prefix
        relative_path = key[len(prefix):].lstrip('/')
        local_path = os.path.join(target_dir, relative_path)
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        s3_client.download_file(bucket, key, local_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=parallelism) as executor:
        list(executor.map(download_file, all_keys))


# pylint: disable=too-many-positional-arguments,too-many-arguments
def download_cloudtrail_logs(target_dir, bucket, cloudtrail_prefix, org_ids,
                             account_ids, regions, from_date, to_date, parallelism):
    """Downloads cloudtrail logs matching the given arguments to the target dir"""
    prefixes = _s3_key_prefixes(cloudtrail_prefix, org_ids, account_ids, regions, to_date, from_date)
    _s3_download_recursive(bucket, prefixes, target_dir, parallelism)
