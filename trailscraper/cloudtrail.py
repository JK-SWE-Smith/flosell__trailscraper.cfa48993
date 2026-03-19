"""Functions to get CloudTrail records from disk"""
import datetime
import gzip
import json
import logging
import os
import re

import pytz
from toolz import pipe
from toolz.curried import filter as filterz

from trailscraper.boto_service_definitions import boto_operation_definition
from trailscraper.iam import Statement, Action

ALL_RECORDS_FILTERED = "No records matching your criteria found! Did you use the right filters? " \
                       "Did you download the right logfiles? "\
                       "It might take about 15 minutes for events to turn up in CloudTrail logs."


class Record:
    """Represents a CloudTrail record"""

    def __init__(self, event_source, event_name, resource_arns=None,
        assumed_role_arn=None, event_time=None, raw_source=None):
        """TODO: Implement this function"""
        self.event_source = event_source
        self.event_name = event_name
        self.resource_arns = resource_arns or []
        self.assumed_role_arn = assumed_role_arn
        self.event_time = event_time
        self.raw_source = raw_source

    def __repr__(self):
        """TODO: Implement this function"""
        return f"Record(event_source={self.event_source!r}, event_name={self.event_name!r}, resource_arns={self.resource_arns!r}, assumed_role_arn={self.assumed_role_arn!r}, event_time={self.event_time!r})"

    def __eq__(self, other):
        """TODO: Implement this function"""
        if not isinstance(other, Record):
            return False
        return (self.event_source == other.event_source and
                self.event_name == other.event_name and
                self.resource_arns == other.resource_arns and
                self.assumed_role_arn == other.assumed_role_arn and
                self.event_time == other.event_time)

    def __hash__(self):
        """TODO: Implement this function"""
        return hash((self.event_source, self.event_name, tuple(self.resource_arns), self.assumed_role_arn, self.event_time))

    def __ne__(self, other):
        """TODO: Implement this function"""
        return not self.__eq__(other)

    def _source_to_iam_prefix(self):
        """TODO: Implement this function"""
        # Common AWS service mappings to IAM prefixes
        # The eventSource typically ends with ".amazonaws.com"
        if self.event_source.endswith('.amazonaws.com'):
            return self.event_source.replace('.amazonaws.com', '')
        return self.event_source

    def _event_name_to_iam_action(self):
        """TODO: Implement this function"""
        # Convert CloudTrail event name to IAM action format
        # e.g., "ListBuckets" -> "s3:ListBuckets"
        prefix = self._source_to_iam_prefix()
        return f"{prefix}:{self.event_name}"

    def _to_api_gateway_statement(self):
        """TODO: Implement this function"""
        # For API Gateway, we need to create a statement with the API Gateway ARN
        # Find the API Gateway resource ARN
        for arn in self.resource_arns:
            if 'apigateway' in arn:
                return Statement(
                    effect="Allow",
                    actions=[Action("execute-api:Invoke")],
                    resources=[arn]
                )
        return None

    def to_statement(self):
        """Converts record into a matching IAM Policy Statement"""
        """TODO: Implement this function"""
        # First try API Gateway specific statement
        api_gateway_statement = self._to_api_gateway_statement()
        if api_gateway_statement:
            return api_gateway_statement
        
        # For other services, create a generic statement
        action = self._event_name_to_iam_action()
        
        return Statement(
            effect="Allow",
            actions=[Action(action)],
            resources=self.resource_arns
        )


class LogFile:
    """Represents a single CloudTrail Log File"""

    def __init__(self, path):
        self._path = path

    def timestamp(self):
        """Returns the timestamp the log file was delivered"""
        dstr = self.filename().split('_')[3]
        # using manual substring instead of strptime for performance reasons
        # inspired by https://stackoverflow.com/a/14166888
        return datetime.datetime(*map(int, [dstr[:4], dstr[4:6], dstr[6:8], dstr[9:11], dstr[11:13]])) \
            .replace(tzinfo=pytz.utc)

    def filename(self):
        """Name of the logfile (without path)"""
        return os.path.split(self._path)[-1]

    def has_valid_filename(self):
        """Returns if the log file represented has a valid filename"""
        pattern = re.compile(r"[0-9]+_CloudTrail_[a-z0-9-]+_[0-9TZ]+_[a-zA-Z0-9]+\.json\.gz")
        return pattern.match(self.filename())

    def records(self):
        """Returns CloudTrail Records in this log file"""
        logging.debug("Loading %s", self._path)

        try:
            with gzip.open(self._path, 'rt') as unzipped:
                json_data = json.load(unzipped)
                records = json_data['Records']
                return parse_records(records)
        except (IOError, OSError) as error:
            logging.warning("Could not load %s: %s", self._path, error)
            return []

    def contains_events_for_timeframe(self, from_date, to_date):
        """Returns true if this logfile likely contains events in the relevant timeframe"""
        return from_date <= self.timestamp() <= to_date + datetime.timedelta(hours=1)


def _resource_arns(json_record):
    resources = json_record.get('resources', [])
    arns = [resource['ARN'] for resource in resources if 'ARN' in resource]
    return arns


def _assumed_role_arn(json_record):
    user_identity = json_record['userIdentity']
    if 'type' in user_identity \
            and user_identity['type'] == 'AssumedRole' \
            and 'sessionContext' in user_identity:
        return user_identity['sessionContext']['sessionIssuer']['arn']
    return None


def _parse_record(json_record):
    try:
        return Record(json_record['eventSource'],
                      json_record['eventName'],
                      event_time=datetime.datetime.strptime(json_record['eventTime'],
                                                            "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=pytz.utc),
                      resource_arns=_resource_arns(json_record),
                      assumed_role_arn=_assumed_role_arn(json_record),
                      raw_source=json_record)
    except KeyError as error:
        logging.warning("Could not parse %s: %s", json_record, error)
        return None


def parse_records(json_records):
    """Convert JSON Records into Record objects"""
    parsed_records = [_parse_record(record) for record in json_records]
    return [r for r in parsed_records if r is not None]

def _by_timeframe(from_date, to_date):
    return lambda record: record.event_time is None or \
                          (from_date <= record.event_time <= to_date)


def _by_role_arns(arns_to_filter_for):
    if arns_to_filter_for is None:
        arns_to_filter_for = []

    return lambda record: (record.assumed_role_arn in arns_to_filter_for) or (len(arns_to_filter_for) == 0)


def filter_records(records,
                   arns_to_filter_for=None,
                   from_date=datetime.datetime(1970, 1, 1, tzinfo=pytz.utc),
                   to_date=datetime.datetime.now(tz=pytz.utc)):
    """Filter records so they match the given condition"""
    result = list(pipe(records, filterz(_by_timeframe(from_date, to_date)), filterz(_by_role_arns(arns_to_filter_for))))
    if not result:
        logging.warning(ALL_RECORDS_FILTERED)

    return result
