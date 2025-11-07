import mysql from 'mysql2/promise';

const pool = mysql.createPool({
    host: 'localhost',
    port: 3306,
    user: 'root',  // Cambia esto por tu usuario de MySQL
    password: '',  // Cambia esto por tu contraseña de MySQL (si tienes una)
    database: 'enyoi',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Verificar conexión
pool.getConnection()
    .then(connection => {
        console.log('✓ Conectado a la base de datos MySQL');
        connection.release();
    })
    .catch(err => {
        console.error('✗ Error al conectar a MySQL:', err.message);
    });

export default pool;
