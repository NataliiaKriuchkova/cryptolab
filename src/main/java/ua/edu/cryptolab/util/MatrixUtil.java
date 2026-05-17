// src/main/java/ua/edu/cryptolab/util/MatrixUtil.java
package ua.edu.cryptolab.util;

/**
 * Matrix operations for Hill cipher (modular arithmetic).
 * All operations done mod N (typically 33 for Ukrainian alphabet).
 */
public final class MatrixUtil {

    private MatrixUtil() {}

    /** Matrix multiplication mod m */
    public static int[][] multiply(int[][] A, int[][] B, int mod) {
        int n = A.length;
        int[][] result = new int[n][n];
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                for (int k = 0; k < n; k++) {
                    result[i][j] = (result[i][j] + A[i][k] * B[k][j]) % mod;
                }
            }
        }
        return result;
    }

    /** Determinant mod m (for 2x2 and 3x3 matrices) */
    public static int determinant(int[][] matrix, int mod) {
        int n = matrix.length;
        if (n == 2) {
            return ((matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % mod + mod) % mod;
        }
        // 3x3 cofactor expansion
        int det = 0;
        for (int j = 0; j < 3; j++) {
            int minor = matrix[1][(j+1)%3] * matrix[2][(j+2)%3]
                    - matrix[1][(j+2)%3] * matrix[2][(j+1)%3];
            det = (det + matrix[0][j] * minor) % mod;
        }
        return ((det % mod) + mod) % mod;
    }

    /** Inverse of a 2x2 matrix mod m */
    public static int[][] inverse2x2(int[][] matrix, int mod) {
        int det = determinant(matrix, mod);
        long detInv = NumberTheoryUtil.modInverse(det, mod);
        if (detInv == -1) {
            throw new ArithmeticException(
                    "Матриця не має оберненої (det=" + det + " не має оберненого mod " + mod + ")");
        }

        int[][] inv = new int[2][2];
        inv[0][0] = (int)((matrix[1][1] * detInv) % mod);
        inv[0][1] = (int)(((-matrix[0][1] + mod) * detInv) % mod);
        inv[1][0] = (int)(((-matrix[1][0] + mod) * detInv) % mod);
        inv[1][1] = (int)((matrix[0][0] * detInv) % mod);
        return inv;
    }

    /** Format matrix as readable string */
    public static String format(int[][] matrix) {
        StringBuilder sb = new StringBuilder();
        for (int[] row : matrix) {
            sb.append("[ ");
            for (int val : row) sb.append(String.format("%3d ", val));
            sb.append("]\n");
        }
        return sb.toString();
    }
}
