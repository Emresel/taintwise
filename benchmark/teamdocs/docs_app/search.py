from django.db import connection

SORT_COLUMNS = {"title": "title", "updated": "updated"}


def search_documents(workspace_id, query, sort="updated"):
    column = SORT_COLUMNS.get(sort, "updated")
    sql = "SELECT id, title FROM docs_app_document WHERE workspace_id = %s AND title ILIKE %s ORDER BY " + column
    with connection.cursor() as cur:
        cur.execute(sql, [workspace_id, "%" + query + "%"])
        return cur.fetchall()


def documents_by_tag(workspace_id, tag):
    with connection.cursor() as cur:
        cur.execute(
            f"SELECT d.id, d.title FROM docs_app_document d JOIN docs_app_tag t ON t.document_id = d.id "
            f"WHERE d.workspace_id = {int(workspace_id)} AND t.name = '{tag}'"
        )
        return cur.fetchall()
