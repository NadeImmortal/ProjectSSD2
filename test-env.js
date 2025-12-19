require('dotenv').config();
console.log('Testing environment variables...');
console.log('JWT_SECRET exists:', process.env.JWT_SECRET ? 'YES' : 'NO');
console.log('JWT_SECRET length:', process.env.JWT_SECRET ? process.env.JWT_SECRET.length : 0);
console.log('NODE_ENV:', process.env.NODE_ENV);
