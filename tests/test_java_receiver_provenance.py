"""readLine()/getString() are taint sources only on receivers traced to external input."""
from vulnscanner.analyzers.ast_java import JavaASTAnalyzer


def _vulns(body: str) -> list:
    src = (
        "import java.io.*; import java.net.*; import java.sql.*;\n"
        "public class T {\n"
        "  public void run(Connection conn, Socket socket) throws Exception {\n"
        f"{body}\n"
        "  }\n}\n"
    )
    return [f for f in JavaASTAnalyzer().analyze("T.java", src) if "SQL" in f.rule_id]


def test_socket_readline_is_tainted():
    body = """
    InputStreamReader isr = new InputStreamReader(socket.getInputStream(), "UTF-8");
    BufferedReader br = new BufferedReader(isr);
    String data = br.readLine();
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE n='" + data + "'");"""
    assert _vulns(body)


def test_stdin_readline_is_tainted():
    body = """
    BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
    String data = br.readLine();
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE n='" + data + "'");"""
    assert _vulns(body)


def test_file_readline_is_not_tainted():
    body = """
    BufferedReader br = new BufferedReader(new FileReader("/etc/app/names.txt"));
    String data = br.readLine();
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE n='" + data + "'");"""
    assert not _vulns(body)


def test_resultset_getstring_is_tainted():
    body = """
    ResultSet rs = conn.createStatement().executeQuery("SELECT name FROM users");
    String data = rs.getString(1);
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE n='" + data + "'");"""
    assert _vulns(body)


def test_non_resultset_getstring_is_not_tainted():
    body = """
    java.util.ResourceBundle msgs = java.util.ResourceBundle.getBundle("msgs");
    String data = msgs.getString("table");
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM " + data);"""
    assert not _vulns(body)
