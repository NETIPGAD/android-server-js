require('dotenv').config({ override: true });
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');
const cors = require('cors');
const app = express();
const port = process.env.PORT || 3000;

// Debugging: Cetak variabel lingkungan
console.log('Environment variables:', {
  DB_HOST: process.env.DB_HOST,
  DB_USER: process.env.DB_USER,
  DB_PASSWORD: process.env.DB_PASSWORD,
  DB_NAME: process.env.DB_NAME,
  PORT: process.env.PORT
});

// Middleware
app.use(cors());
app.use(bodyParser.json());

// MySQL Database Connection
const dbConfig = {
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: 3306 // Port default MySQL
};

// Create MySQL Connection Pool
const pool = mysql.createPool(dbConfig);

// Create Users Table and Counter Table
async function initializeDatabase() {
  const createCounterTableQuery = `
    CREATE TABLE IF NOT EXISTS user_counter (
      counter INT NOT NULL
    )
  `;
  const createUsersTableQuery = `
    CREATE TABLE IF NOT EXISTS users (
      id_user VARCHAR(10) NOT NULL PRIMARY KEY,
      username VARCHAR(50) NOT NULL UNIQUE,
      email VARCHAR(100) NOT NULL UNIQUE,
      password VARCHAR(255) NOT NULL
    )
  `;
  try {
    const connection = await pool.getConnection();
    
    // Buat tabel user_counter jika belum ada
    await connection.query(createCounterTableQuery);
    
    // Inisialisasi counter jika belum ada
    const [counterRows] = await connection.query('SELECT * FROM user_counter');
    if (counterRows.length === 0) {
      await connection.query('INSERT INTO user_counter (counter) VALUES (0)');
    }
    
    // Buat tabel users
    await connection.query(createUsersTableQuery);
    
    connection.release();
    console.log('Users and counter tables created or already exist in nandamyi_android');
  } catch (err) {
    console.error('Error initializing database:', err);
    throw err;
  }
}
initializeDatabase();

// Fungsi untuk menghasilkan id_user dengan format UXXX
async function generateIdUser(connection) {
  try {
    // Mulai transaksi
    await connection.beginTransaction();
    
    // Tingkatkan counter
    await connection.query('UPDATE user_counter SET counter = counter + 1');
    
    // Ambil nilai counter terbaru
    const [rows] = await connection.query('SELECT counter FROM user_counter');
    const counter = rows[0].counter;
    
    // Format id_user (U001, U002, dll.)
    const idUser = `U${String(counter).padStart(3, '0')}`;
    
    await connection.commit();
    return idUser;
  } catch (err) {
    await connection.rollback();
    throw err;
  }
}

// Register User (Create)
app.post('/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password) {
    return res.status(400).json({ message: 'All fields are required' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const connection = await pool.getConnection();
    try {
      // Generate id_user
      const idUser = await generateIdUser(connection);
      
      // Insert user
      await connection.query(
        'INSERT INTO users (id_user, username, email, password) VALUES (?, ?, ?, ?)',
        [idUser, username, email, hashedPassword]
      );
      
      connection.release();
      res.status(201).json({ 
        message: 'User registered successfully', 
        id_user: idUser 
      });
    } catch (err) {
      connection.release();
      throw err;
    }
  } catch (err) {
    console.error('Error in /register:', err);
    if (err.code === 'ER_DUP_ENTRY') {
      res.status(400).json({ message: 'Username, email, or id_user already exists' });
    } else {
      res.status(500).json({ message: 'Server error', error: err.message });
    }
  }
});

// Forgot Password
app.post('/forgot-password', async (req, res) => {
  const { username, email, new_password } = req.body;
  if (!username || !email || !new_password) {
    return res.status(400).json({ message: 'Username, email, and new password are required' });
  }

  try {
    const [rows] = await pool.query(
      'SELECT * FROM users WHERE username = ? AND email = ?',
      [username, email]
    );
    if (rows.length === 0) {
      return res.status(404).json({ message: 'User not found with the provided username and email' });
    }

    const user = rows[0];
    const hashedPassword = await bcrypt.hash(new_password, 10);
    await pool.query(
      'UPDATE users SET password = ? WHERE id_user = ?',
      [hashedPassword, user.id_user]
    );

    res.status(200).json({ 
      message: 'Password reset successfully', 
      user: { 
        id_user: user.id_user, 
        username: user.username, 
        email: user.email 
      } 
    });
  } catch (err) {
    console.error('Error in /forgot-password:', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

// Login User
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }

  try {
    const [rows] = await pool.query('SELECT * FROM users WHERE username = ?', [username]);
    if (rows.length === 0) {
      return res.status(401).json({ message: 'Invalid username or password' });
    }

    const user = rows[0];
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid username or password' });
    }

    res.status(200).json({ 
      message: 'Login successful', 
      user: { 
        id_user: user.id_user, 
        username: user.username, 
        email: user.email 
      } 
    });
  } catch (err) {
    console.error('Error in /login:', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

// Get All Users (Read)
app.get('/users', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT id_user, username, email FROM users');
    res.status(200).json(rows);
  } catch (err) {
    console.error('Error in /users:', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

// Get User by id_user (Read)
app.get('/users/:id_user', async (req, res) => {
  const { id_user } = req.params;
  try {
    const [rows] = await pool.query('SELECT id_user, username, email FROM users WHERE id_user = ?', [id_user]);
    if (rows.length === 0) {
      return res.status(404).json({ message: 'User not found' });
    }
    res.status(200).json(rows[0]);
  } catch (err) {
    console.error('Error in /users/:id_user:', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

// Update User
app.put('/users/:id_user', async (req, res) => {
  const { id_user } = req.params;
  const { username, email, password } = req.body;
  try {
    let query = 'UPDATE users SET ';
    const values = [];
    if (username) {
      query += 'username = ?, ';
      values.push(username);
    }
    if (email) {
      query += 'email = ?, ';
      values.push(email);
    }
    if (password) {
      query += 'password = ?, ';
      values.push(await bcrypt.hash(password, 10));
    }
    if (values.length === 0) {
      return res.status(400).json({ message: 'No fields provided for update' });
    }
    query = query.slice(0, -2); // Remove trailing comma
    query += ' WHERE id_user = ?';
    values.push(id_user);

    const [result] = await pool.query(query, values);
    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'User not found' });
    }
    res.status(200).json({ message: 'User updated successfully' });
  } catch (err) {
    console.error('Error in /users/:id_user (PUT):', err);
    if (err.code === 'ER_DUP_ENTRY') {
      res.status(400).json({ message: 'Username or email already exists' });
    } else {
      res.status(500).json({ message: 'Server error', error: err.message });
    }
  }
});

// Delete User
app.delete('/users/:id_user', async (req, res) => {
  const { id_user } = req.params;
  try {
    const [result] = await pool.query('DELETE FROM users WHERE id_user = ?', [id_user]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ message: 'User not found' });
    }
    res.status(200).json({ message: 'User deleted successfully' });
  } catch (err) {
    console.error('Error in /users/:id_user (DELETE):', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

// Start Server
app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});
module.exports = app; // Tambahkan ini