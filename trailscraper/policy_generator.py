"""Functions responsible for generating a policy from a set of CloudTrail Records"""

import toolz
from toolz import pipe
from toolz.curried import filter as filterz
from toolz.curried import map as mapz
from toolz.curried import sorted as sortedz

from trailscraper.cloudtrail import Record
from trailscraper.iam import PolicyDocument, Statement


def _combine_statements_by(key):
    def _combine_statements_by(key):
        def _result(statements):
            """Combines statements that share the same value for the given key"""
            from collections import defaultdict
        
            grouped = defaultdict(list)
            for statement in statements:
                grouped[key(statement)].append(statement)
        
            combined = []
            for group_key, group_statements in grouped.items():
                if len(group_statements) == 1:
                    combined.append(group_statements[0])
                else:
                    # Combine multiple statements - start with the first one
                    # and merge others into it
                    combined_statement = group_statements[0]
                    for statement in group_statements[1:]:
                        combined_statement = combined_statement.combine(statement)
                    combined.append(combined_statement)
        
            return combined
    
        return _result

    return _result


def generate_policy(selected_records):
    """Generates a policy from a set of records"""
    statements = pipe(selected_records,
                      mapz(Record.to_statement),
                      filterz(lambda statement: statement is not None),
                      _combine_statements_by(lambda statement: statement.Resource),
                      _combine_statements_by(lambda statement: statement.Action),
                      sortedz())

    return PolicyDocument(
        Version="2012-10-17",
        Statement=statements,
    )
