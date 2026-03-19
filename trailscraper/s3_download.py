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
    thread_local = threading.local()
    def get_s3_client():
        if not hasattr(thread_local, "s3_client"):
            thread_local.s3_client = boto3.client('s3')
        return thread_local.s3_client

    def _download_file(key):
        target_file = target_dir + os.sep + key
        logging.info("Downloading %s/%s to %s", bucket, key, target_file)
        # replace with get_object to get rid of extra HEAD call?
        get_s3_client().download_file(bucket, key, target_file)

    def _starts_with_prefix(potential_prefix):
        for prefix in prefixes:
            # potential_prefix always has a trailing slash so this match is good enough:
            if prefix.startswith(potential_prefix):
                return True
        return False

    def _list_files_to_download(current_prefix):
        s3_client = get_s3_client()
    
        response = s3_client.list_objects_v2(Bucket=bucket, Prefix=current_prefix, Delimiter='/')
    
        # Check for "folders" (common prefixes) and recurse into them
        if 'CommonPrefixes' in response:
            for common_prefix in response['CommonPrefixes']:
                sub_prefix = common_prefix['Prefix']
                if _starts_with_prefix(sub_prefix):
                    yield from _list_files_to_download(sub_prefix)
    
        # Check for files and yield those that match our prefixes
        if 'Contents' in response:
            for obj in response['Contents']:
                key = obj['Key']
                if _starts_with_prefix(key):
                    yield key

    files_to_download = _list_files_to_download("")

    with concurrent.futures.ThreadPoolExecutor(max_workers=parallelism) as executor:
        results = executor.map(_download_file, files_to_download)
        consume(results) # Ensure we raise exceptions


# pylint: disable=too-many-positional-arguments,too-many-arguments
def download_cloudtrail_logs(target_dir, bucket, cloudtrail_prefix, org_ids,
                             account_ids, regions, from_date, to_date, parallelism):
    """Downloads cloudtrail logs matching the given arguments to the target dir"""
    prefixes = _s3_key_prefixes(cloudtrail_prefix, org_ids, account_ids, regions, from_date, to_date)
    _s3_download_recursive(bucket, prefixes, target_dir, parallelism)
