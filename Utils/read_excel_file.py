from loguru import logger
import pandas as pd

def read_xlsx_file(file_path):
    """Read the xlsx file and return a list of dictionaries representing the rules."""
    try:
        df = pd.read_excel(file_path)
        rules = df.to_dict(orient='records')
        logger.info(f"Successfully read {len(rules)} rules from {file_path}")
        return rules
    except Exception as e:
        logger.error("Failed to read xlsx file: %s", e)
        raise