import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import pool from './db.js';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// Configuración de middleware
app.use(cors());
app.use(express.json());

// Logging de peticiones
app.use((req, res, next) => {
    console.log(`${req.method} ${req.url}`);
    next();
});

// Servir archivos estáticos DESPUÉS del logging
app.use(express.static(path.join(__dirname, 'public')));

const SECRET_KEY = 'secreto';


app.post('/registrar', async (req, res) => {
  const { nombre, email, password } = req.body;

    if (!nombre || !email || !password) {
        return res.status(400).json({ message: 'Faltan campos obligatorios' });
    }

    try {
        // Verificar si el email ya existe
        const [existingUser] = await pool.query('SELECT * FROM usuarios WHERE email = ?', [email]);
        
        if (existingUser.length > 0) {
            return res.status(400).json({ message: 'El email ya está registrado' });
        }

        const passHash = await bcrypt.hash(password, 10);

        await pool.query(
            'INSERT INTO usuarios (nombre, email, password_hash) VALUES (?, ?, ?)',
            [nombre, email, passHash]
        );

        return res.status(201).json({ message: 'Usuario registrado exitosamente' });
    } catch (error) {
        console.error('Error al registrar usuario:', error);
        return res.status(500).json({ message: 'Error en el servidor', error: error.message });
    }

});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email) {
    return res.status(400).json({ message: 'Falta el email' });
  }
    if (!password) {
        return res.status(400).json({ message: 'Falta la contraseña' });
    }

    try {
        const [users] = await pool.query('SELECT * FROM usuarios WHERE email = ?', [email]);

        if (users.length === 0) {
            return res.status(401).json({ message: 'Usuario no encontrado' });
        }

        const user = users[0];
        
        console.log('Password ingresado:', password);
        console.log('Hash en BD:', user.password_hash);
        
        const passIsValid = await bcrypt.compare(password, user.password_hash);
        
        console.log('¿Contraseña válida?:', passIsValid);

        if (!passIsValid) {
            return res.status(401).json({ message: 'Contraseña incorrecta' });
        }
        
        const token = jwt.sign({ 
            id: user.id,
            nombre: user.nombre,
            email: user.email 
        }, SECRET_KEY, { expiresIn: '1h' });

        console.log('Token generado:', token);
        res.json({ token, usuario: { id: user.id, nombre: user.nombre, email: user.email } });
    } catch (error) {
        console.error('Error al hacer login:', error);
        return res.status(500).json({ message: 'Error en el servidor', error: error.message });
    }
    
});

const verificarToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];

    if (!authHeader) {
        return res.status(403).json({ message: 'Token no proporcionado' });
    }

    // Extraer el token (eliminar "Bearer " si existe)
    const token = authHeader.startsWith('Bearer ') 
        ? authHeader.substring(7) 
        : authHeader;

    jwt.verify(token, SECRET_KEY, (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Token inválido o expirado', error: err.message });
        }
        req.user = decoded;
        next();
    });
};

// Ruta protegida con GET
app.get('/protegido', verificarToken, (req, res) => {
    res.json({ 
        message: 'Acceso concedido a ruta protegida',
        usuario: req.user
    });
});

/* ============ RUTAS PARA SEGUIDORES ============

// Obtener todos los seguidores (protegida)
app.get('/api/seguidores', verificarToken, async (req, res) => {
    try {
        const [seguidores] = await pool.query('SELECT * FROM seguidores ORDER BY id DESC');
        res.json(seguidores);
    } catch (error) {
        console.error('Error al obtener seguidores:', error);
        res.status(500).json({ message: 'Error al obtener seguidores', error: error.message });
    }
});

// Registrar un nuevo seguidor (protegida)
app.post('/api/seguidores', verificarToken, async (req, res) => {
    const { cedula, nombres, apellidos, comuna, barrio, direccion, lider, observaciones, fecha_observacion } = req.body;

    if (!cedula || !nombres || !apellidos) {
        return res.status(400).json({ message: 'Cédula, nombres y apellidos son obligatorios' });
    }

    try {
        // Verificar si ya existe la cédula
        const [existing] = await pool.query('SELECT * FROM seguidores WHERE cedula = ?', [cedula]);
        
        if (existing.length > 0) {
            return res.status(400).json({ message: 'Ya existe un seguidor con esa cédula' });
        }

        await pool.query(
            `INSERT INTO seguidores (cedula, nombres, apellidos, comuna, barrio, direccion, lider, observaciones, fecha_observacion) 
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [cedula, nombres, apellidos, comuna || null, barrio || null, direccion || null, lider || 'NO', observaciones || null, fecha_observacion || null]
        );

        res.status(201).json({ message: 'Seguidor registrado exitosamente' });
    } catch (error) {
        console.error('Error al registrar seguidor:', error);
        res.status(500).json({ message: 'Error al registrar seguidor', error: error.message });
    }
});

// Actualizar un seguidor (protegida)
app.put('/api/seguidores/:id', verificarToken, async (req, res) => {
    const { id } = req.params;
    const { cedula, nombres, apellidos, comuna, barrio, direccion, lider, observaciones, fecha_observacion } = req.body;

    try {
        await pool.query(
            `UPDATE seguidores SET cedula=?, nombres=?, apellidos=?, comuna=?, barrio=?, direccion=?, lider=?, observaciones=?, fecha_observacion=? 
             WHERE id=?`,
            [cedula, nombres, apellidos, comuna, barrio, direccion, lider, observaciones, fecha_observacion, id]
        );

        res.json({ message: 'Seguidor actualizado exitosamente' });
    } catch (error) {
        console.error('Error al actualizar seguidor:', error);
        res.status(500).json({ message: 'Error al actualizar seguidor', error: error.message });
    }
});

// Eliminar un seguidor (protegida)
app.delete('/api/seguidores/:id', verificarToken, async (req, res) => {
    const { id } = req.params;

    try {
        await pool.query('DELETE FROM seguidores WHERE id = ?', [id]);
        res.json({ message: 'Seguidor eliminado exitosamente' });
    } catch (error) {
        console.error('Error al eliminar seguidor:', error);
        res.status(500).json({ message: 'Error al eliminar seguidor', error: error.message });
    }
});
*/
// ============ RUTAS PARA ESTUDIANTES ============

// Obtener todos los estudiantes (protegida)
app.get('/api/estudiantes', verificarToken, async (req, res) => {
    try {
        const [estudiantes] = await pool.query('SELECT * FROM estudiantes ORDER BY id DESC');
        res.json(estudiantes);
    } catch (error) {
        console.error('Error al obtener estudiantes:', error);
        res.status(500).json({ message: 'Error al obtener estudiantes', error: error.message });
    }
});

// Registrar un nuevo estudiante (protegida)
app.post('/api/estudiantes', verificarToken, async (req, res) => {
    const datos = req.body;

    // Validar campos obligatorios básicos
    if (!datos.nombre || !datos.apellido || !datos.cedula) {
        return res.status(400).json({ message: 'Nombre, apellido y cédula son obligatorios' });
    }

    try {
        const campos = Object.keys(datos);
        const valores = Object.values(datos);
        const placeholders = campos.map(() => '?').join(', ');
        
        await pool.query(
            `INSERT INTO estudiantes (${campos.join(', ')}) VALUES (${placeholders})`,
            valores
        );

        res.status(201).json({ message: 'Estudiante registrado exitosamente' });
    } catch (error) {
        console.error('Error al registrar estudiante:', error);
        res.status(500).json({ message: 'Error al registrar estudiante', error: error.message });
    }
});

// Actualizar un estudiante (protegida)
app.put('/api/estudiantes/:id', verificarToken, async (req, res) => {
    const { id } = req.params;
    const datos = req.body;

    try {
        const campos = Object.keys(datos).map(campo => `${campo}=?`).join(', ');
        const valores = [...Object.values(datos), id];
        
        await pool.query(
            `UPDATE estudiantes SET ${campos} WHERE id=?`,
            valores
        );

        res.json({ message: 'Estudiante actualizado exitosamente' });
    } catch (error) {
        console.error('Error al actualizar estudiante:', error);
        res.status(500).json({ message: 'Error al actualizar estudiante', error: error.message });
    }
});

// Eliminar un estudiante (protegida)
app.delete('/api/estudiantes/:id', verificarToken, async (req, res) => {
    const { id } = req.params;

    try {
        await pool.query('DELETE FROM estudiantes WHERE id = ?', [id]);
        res.json({ message: 'Estudiante eliminado exitosamente' });
    } catch (error) {
        console.error('Error al eliminar estudiante:', error);
        res.status(500).json({ message: 'Error al eliminar estudiante', error: error.message });
    }
});

// Rutas para servir archivos HTML explícitamente
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/login.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/registro.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'registro.html'));
});

app.get('/seguidores.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'seguidores.html'));
});

app.get('/estudiantes.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'estudiantes.html'));
});

const server = app.listen(3000, () => {
  console.log('Servidor iniciado en el puerto 3000');
  console.log('Accede a: http://localhost:3000/login.html');
});

server.on('error', (error) => {
  if (error.code === 'EADDRINUSE') {
    console.error('El puerto 3000 ya está en uso. Cierra otras instancias del servidor.');
  } else {
    console.error('Error del servidor:', error);
  }
});

process.on('uncaughtException', (error) => {
  console.error('Error no capturado:', error);
});

process.on('unhandledRejection', (error) => {
  console.error('Promesa rechazada:', error);
});

