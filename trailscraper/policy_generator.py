"""Functions responsible for generating a policy from a set of CloudTrail Records"""

import toolz
from toolz import pipe
from toolz.curried import filter as filterz
from toolz.curried import map as mapz
from toolz.curried import sorted as sortedz

from trailscraper.cloudtrail import Record
from trailscraper.iam import PolicyDocument, Statement


def _combine_statements_by(key):
    def _result(statements):
        def key_function(statement):
            """TODO: Implement this function"""
            return key(statement)
        return list(toolz.reduceby(key_function, Statement.merge, statements).values())

    return _result


def generate_policy(selected_records):
    """Generates a policy from a set of records"""
    def record_to_statement(record):
        return Statement(
            Effect="Allow",
            Action=[record.action],
            Resource=[record.resource_arn]
        )

    def statement_key(statement):
        return (statement.resource,)

    statements = pipe(
        selected_records,
        mapz(record_to_statement),
        list
    )

    combined_statements = _combine_statements_by(statement_key)(statements)

    return PolicyDocument(
        Version="2012-10-17",
        Statement=combined_statements
    )
