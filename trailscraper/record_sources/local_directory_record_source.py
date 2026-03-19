"""Module for LocalDirectoryRecordSource"""
import logging
import os

from toolz import pipe
from toolz.curried import filter as filterz
from toolz.curried import last as lastz
from toolz.curried import map as mapz
from toolz.curried import mapcat as mapcatz
from toolz.curried import sorted as sortedz

from trailscraper.cloudtrail import LogFile


class LocalDirectoryRecordSource:
    """Class to represent cloudtrail records stored on disk"""

    def __init__(self, log_dir):
        """Initialize the LocalDirectoryRecordSource with a directory path"""
        self.log_dir = log_dir

    def _valid_log_files(self):
        """Get all valid CloudTrail log files in the directory"""
        if not os.path.exists(self.log_dir):
            return []
        
        return pipe(
            os.listdir(self.log_dir),
            filterz(lambda f: f.endswith('.json.gz') or f.endswith('.json')),
            mapz(lambda f: os.path.join(self.log_dir, f)),
            list
        )

    def load_from_dir(self, from_date, to_date):
        """Loads all CloudTrail Records in a file"""
        valid_files = self._valid_log_files()
        
        return pipe(
            valid_files,
            mapz(LogFile),
            mapcatz(lambda log_file: log_file.records),
            filterz(lambda record: from_date <= record['EventTime'].date() <= to_date),
            list
        )

    def last_event_timestamp_in_dir(self):
        """Return the timestamp of the most recent event in the given directory"""
        valid_files = self._valid_log_files()
        
        if not valid_files:
            return None
        
        return pipe(
            valid_files,
            mapz(LogFile),
            mapcatz(lambda log_file: log_file.records),
            mapz(lambda record: record['EventTime']),
            sortedz(reverse=True),
            lastz,
            lambda x: x
        )
