from repo import execute_report


def process_order(buyer):
    query = "SELECT * FROM orders WHERE buyer = '" + buyer + "'"
    return execute_report(query)
