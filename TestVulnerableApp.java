import java.io.*;
import java.sql.*;
import java.util.*;

public class TestVulnerableApp {

    static String DB_USER = "admin";
    static String DB_PASS = System.getenv("DB_PASSWORD");

    public static void main(String[] args) throws IOException, SQLException, ClassNotFoundException {
        Scanner sc = new Scanner(System.in);

        System.out.println("Enter user id:");
        String userId = sc.nextLine();

        Connection conn = DriverManager.getConnection(
            "jdbc:mysql://localhost:3306/testdb",
            DB_USER,
            DB_PASS
        );

        String query = "SELECT * FROM users WHERE id = ?";
        PreparedStatement pstmt = conn.prepareStatement(query);
        pstmt.setString(1, userId);
        ResultSet rs = pstmt.executeQuery();

        while (rs.next()) {
            System.out.println(rs.getString("username"));
        }

        rs.close();
        pstmt.close();
        conn.close();

        System.out.println("Enter file name:");
        String filename = sc.nextLine();
        if (!filename.contains("../")) {
            File file = new File("./uploads/" + filename);
            if (file.exists() && !file.isDirectory()) {
                BufferedReader br = new BufferedReader(new FileReader(file));
                System.out.println(br.readLine());
                br.close();
            } else {
                System.out.println("File does not exist or is a directory.");
            }
        } else {
            System.out.println("Invalid file path.");
        }

        sc.close();
    }
}