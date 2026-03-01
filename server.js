const express = require('express');
const path = require('path');
const validator = require('validator'); // Para validación y normalización
const xss = require('xss');           // Para codificación de salida
const helmet = require('helmet');     // Para seguridad de encabezados HTTP

const app = express();

// --- USO DE CÓDIGO SEGURO (Librerías de terceros) ---
// Usamos Helmet para proteger la app de vulnerabilidades comunes de HTTP
app.use(helmet());
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// Simulación de una base de datos con procedimientos controlados
let dataBase = [];

// --- VALIDACIÓN DE ENTRADAS Y NORMALIZACIÓN ---
app.post('/submit-comment', (req, res, next) => {
    try {
        let { username, comment } = req.body;

        // 1. Validación: ¿Existen los datos? ¿Tienen el formato correcto?
        if (!username || !comment) {
            throw new Error('MISSING_FIELDS');
        }

        // 2. Normalización: Limpiamos espacios y convertimos a formatos estándar
        username = validator.trim(username);
        username = validator.escape(username); // Convierte < a &lt;
        
        // 3. Validación específica: Longitud máxima para evitar desbordamientos
        if (!validator.isLength(username, { min: 3, max: 20 })) {
            throw new Error('INVALID_USERNAME');
        }

        // --- CODIFICACIÓN DE SALIDA ---
        // Antes de guardar, nos aseguramos que el comentario no tenga scripts maliciosos
        const safeComment = xss(comment);

        // Guardar en "Base de datos"
        dataBase.push({ user: username, text: safeComment });

        res.redirect('/');
    } catch (err) {
        // Pasamos el error al controlador centralizado
        next(err);
    }
});

// --- MANEJO DE ERRORES PERSONALIZADO ---
app.use((err, req, res, next) => {
    console.error(err.stack); // Log interno para el desarrollador

    // No revelamos detalles de la plataforma al usuario
    let message = "Ocurrió un error inesperado.";
    let status = 500;

    if (err.message === 'MISSING_FIELDS') {
        message = "Por favor, rellena todos los campos.";
        status = 400;
    } else if (err.message === 'INVALID_USERNAME') {
        message = "El nombre de usuario debe tener entre 3 y 20 caracteres.";
        status = 400;
    }

    res.status(status).send(`<h1>Error</h1><p>${message}</p><a href="/">Volver</a>`);
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Endpoint para ver comentarios (Simula salida de DB)
app.get('/comments', (req, res) => {
    res.json(dataBase);
});

app.listen(3000, () => console.log('Servidor seguro en http://localhost:3000'));