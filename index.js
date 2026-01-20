// --- IMPORTACIONES (Imagen 131) ---
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const port = 3000;
const hostname = 'localhost'; //

// --- CONEXIÓN A BASE DE DATOS (Imagen 131) ---
// Nota: useNewUrlParser y useUnifiedTopology ya no son necesarios en versiones nuevas de Mongoose,
// pero los dejo por si tienes una versión anterior como en tu ejemplo.
// --- CÓDIGO NUEVO (CORRECTO) ---
mongoose.connect('mongodb://localhost:27017/');

const db = mongoose.connection;
db.on("error", (error) => console.log(error));
db.once("open", () => console.log("Database connection successful")); //

// --- MODELO DE USUARIO (Imagen 131) ---
const userSchema = new mongoose.Schema({
    username: { type: String, unique: true, required: true }, // Agregué required para seguridad
    password: { type: String, required: true }
});

const User = mongoose.model('User', userSchema); //

// --- MIDDLEWARE PARA JSON (Imagen 132) ---
app.use(express.json()); //

// --- RUTA DE REGISTRO (Imagen 133) ---
app.post('/register', async (req, res) => {
    const { username, password } = req.body;

    try {
        // Verificar si el usuario ya existe
        const existingUser = await User.findOne({ username });
        if (existingUser) {
            return res.status(409).json({ message: 'El usuario ya existe' });
        }

        // Hashear la contraseña
        const hashedPassword = await bcrypt.hash(password, 10);

        // Crear el nuevo usuario
        const newUser = new User({ username, password: hashedPassword });
        await newUser.save();

        res.status(201).json({ message: 'Usuario creado exitosamente' });
    } catch (error) {
        res.status(500).json({ message: 'Error en el servidor' });
    }
}); //

// --- RUTA DE LOGIN (Imagen 132) ---
app.post('/login', async (req, res) => {
    const { username, password } = req.body;

    try {
        // Verificar si el usuario existe
        const user = await User.findOne({ username });
        if (!user) {
            return res.status(404).json({ message: 'Usuario no encontrado' });
        }

        // Verificar la contraseña
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ message: 'Contraseña incorrecta' });
        }

        // Generar y devolver el token JWT
        // Nota: 'secret_key' debería ir en una variable de entorno en un proyecto real
        const token = jwt.sign({ userId: user._id }, 'secret_key', { expiresIn: '1h' }); 
        res.json({ token });

    } catch (error) {
        res.status(500).json({ message: 'Error en el servidor' });
    }
}); //

// --- MIDDLEWARE VERIFICACIÓN JWT (Imagen 134) ---
const verifyToken = (req, res, next) => {
    const token = req.headers['authorization'];

    if (!token) {
        return res.status(401).json({ message: 'No se proporcionó un token' });
    }

    jwt.verify(token, 'secret_key', (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Token inválido' });
        }
        req.userId = decoded.userId;
        next();
    });
}; //

// --- RUTA PROTEGIDA (Imagen 134) ---
app.get('/protected', verifyToken, (req, res) => {
    res.json({ message: 'Ruta protegida', user: req.userId });
}); //

// --- INICIAR SERVIDOR (Imagen 134) ---
app.listen(port, hostname, () => {
    console.log(`Servidor iniciado en http://${hostname}:${port}/`);
}); //