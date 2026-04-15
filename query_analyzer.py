# query_analyzer.py

def is_sensitive_query(query: str) -> bool:
    """
    Analyzes a SQL query string to determine if it is sensitive.
    Sensitive queries include DELETE, UPDATE, DROP, and INSERT.
    """
    if not query:
        return False
        
    query_upper = query.strip().upper()
    sensitive_keywords = ['DELETE', 'UPDATE', 'DROP', 'INSERT', 'ALTER', 'CREATE', 'SELECT']
    
    # Extract the first word of the query to identify the command type
    first_word = query_upper.split(' ')[0]
    
    # Return True if it is considered a sensitive database operation
    return first_word in sensitive_keywords
