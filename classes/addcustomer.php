<?php
require_once 'connection.php';

class Customer {
    private $conn;

    public function __construct() {
        $connect = new connection();
        $this->conn = $connect->connection();
    }

    // Add customer method with validation
    public function addCustomer($name, $email, $password, $country, $city, $contact, $user_role = 2) {
        // Validate email (Ashesi email)
        if (!preg_match("/^[a-zA-Z0-9._%+-]+@ashesi\.edu\.gh$/", $email)) {
            return json_encode(["status" => "error", "message" => "Please use a valid Ashesi email."]);
        }

        // Validate phone number in E.164 format
        if (!preg_match("/^\+?[0-9]{10,15}$/", $contact)) {
            return json_encode(["status" => "error", "message" => "Invalid phone number format."]);
        }

        // Encrypt password
        $hashed_password = password_hash($password, PASSWORD_BCRYPT);

        // Check if email exists
        $stmt = $this->conn->prepare("SELECT * FROM customer WHERE customer_email = :email");
        $stmt->bindParam(":email", $email);
        $stmt->execute();

        if ($stmt->rowCount() > 0) {
            return json_encode(["status" => "error", "message" => "Email already exists!"]);
        }

        // Adding the customer into the database
        $stmt = $this->conn->prepare("INSERT INTO customer (customer_name, customer_email, customer_pass, customer_country, customer_city, customer_contact, user_role) 
                                      VALUES (:name, :email, :password, :country, :city, :contact, :role)");
        $stmt->bindParam(":name", $name);
        $stmt->bindParam(":email", $email);
        $stmt->bindParam(":password", $hashed_password);
        $stmt->bindParam(":country", $country);
        $stmt->bindParam(":city", $city);
        $stmt->bindParam(":contact", $contact);
        $stmt->bindParam(":role", $user_role);

        if ($stmt->execute()) {
            return json_encode(["status" => "success", "message" => "Customer added successfully!"]);
        } else {
            return json_encode(["status" => "error", "message" => "Failed to register customer."]);
        }
    }

    // Login customer method
    public function login($email, $password) {
        $stmt = $this->conn->prepare("SELECT * FROM customer WHERE customer_email = :email");
        $stmt->bindParam(":email", $email);
        $stmt->execute();

        if ($stmt->rowCount() > 0) {
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (password_verify($password, $row['customer_pass'])) {
                return json_encode(["status" => "success", "data" => $row]);
            } else {
                return json_encode(["status" => "error", "message" => "Incorrect password."]);
            }
        }
        return json_encode(["status" => "error", "message" => "Email not found."]);
    }
}
?>
