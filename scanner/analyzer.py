"""
Response Analysis module for detecting SQLi from HTTP responses.
"""
import re
from bs4 import BeautifulSoup

class Analyzer:
    def __init__(self):
        # Common database error regex patterns
        self.error_patterns = {
            "MySQL": re.compile(r"SQL syntax.*MySQL|Warning.*mysql_.*|valid MySQL result|MySqlClient\.", re.I),
            "PostgreSQL": re.compile(r"PostgreSQL.*ERROR|Warning.*\Wpg_.*|valid PostgreSQL result|Npgsql\.|PG::SyntaxError:", re.I),
            "MSSQL": re.compile(r"Driver.* SQL[\-\_\ ]*Server|OLE DB.* SQL Server|\bSQL Server.*Driver|Warning.*mssql_.*|\bSQL Server.*[0-9a-fA-F]{8}|[\s\S]Exception.*\WSystem\.Data\.SqlClient\.", re.I),
            "Oracle": re.compile(r"\bORA-[0-9][0-9][0-9][0-9]|Oracle error|Oracle.*Driver|Warning.*\Woci_.*|Warning.*\Wora_.*", re.I),
            "SQLite": re.compile(r"SQLite/JDBCDriver|SQLite.Exception|System.Data.SQLite.SQLiteException|Warning.*sqlite_.*|Warning.*SQLite3::|Database Error:", re.I)
        }

    def analyze_error(self, response_text):
        """Checks if the response contains known SQL error messages."""
        for db, pattern in self.error_patterns.items():
            if pattern.search(response_text):
                return db
        return None

    def analyze_boolean(self, base_response, true_response, false_response):
        """
        Compares base, true, and false responses to determine boolean SQLi.
        Returns True if likely vulnerable, False otherwise.
        """
        # A simple heuristic: True payload response length is similar to base, False is different
        # Or True payload response content is very similar to base, False is missing elements
        
        base_len = len(base_response.text)
        true_len = len(true_response.text)
        false_len = len(false_response.text)
        
        # If true is close to base, and false is significantly different
        if abs(base_len - true_len) < 50 and abs(base_len - false_len) > 50:
            return True
            
        # Check HTTP status codes
        if true_response.status_code == 200 and false_response.status_code != 200:
            return True
            
        # Optional: structural similarity using BeautifulSoup (heavy, so we'll just check title for now)
        try:
            base_soup = BeautifulSoup(base_response.text, 'html.parser')
            true_soup = BeautifulSoup(true_response.text, 'html.parser')
            false_soup = BeautifulSoup(false_response.text, 'html.parser')
            
            if base_soup.title and true_soup.title and false_soup.title:
                if base_soup.title.string == true_soup.title.string and base_soup.title.string != false_soup.title.string:
                    return True
        except Exception:
            pass

        return False

    def analyze_time(self, base_time, injected_time, delay_threshold=4.0):
        """
        Checks if the injected response took significantly longer.
        delay_threshold should match the sleep time in the payload (usually 5s).
        """
        return injected_time >= base_time + delay_threshold
