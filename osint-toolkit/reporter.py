from database import get_connection


def generate_report(scan_id):
    query = """
        SELECT module, field, value
        FROM scan_results
        WHERE scan_id = %s
        ORDER BY module, field
    """
    with get_connection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(query, (scan_id,))
            results = cursor.fetchall()

    print("======= INVESTIGATION REPORT =======")
    if not results:
        print(f"Nenhum resultado encontrado para a investigação {scan_id}.")
    for result in results:
        print(f"\nModule: {result['module']}")
        print(f"Field: {result['field']}")
        print(f"Value: {result['value']}")
