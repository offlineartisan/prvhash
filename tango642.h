/**
 * tango642.h version 4.3.9
 *
 * The inclusion file for the "tango642" PRVHASH PRNG-based streamed XOR
 * function.
 *
 * Description is available at https://github.com/avaneev/prvhash
 *
 * License
 *
 * Copyright (c) 2020-2023 Aleksey Vaneev
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

#ifndef TANGO642_INCLUDED
#define TANGO642_INCLUDED

#include "prvhash_core.h"

#if PRVHASH_LITTLE_ENDIAN && ( defined( __x86_64__ ) || defined( _M_X64 ))
	#if defined( __AVX512DQ__ ) && defined( __AVX512VL__ )
		#include <immintrin.h>
		#define TANGO642_SIMD_AVX512 1
	#elif defined( __AVX2__ )
		#include <immintrin.h>
		#define TANGO642_SIMD_AVX2 1
	#elif defined( __SSE2__ ) || defined( _M_X64 )
		#include <emmintrin.h>
		#define TANGO642_SIMD_SSE2 1
	#endif
#endif

#define TANGO642_T uint64_t // PRVHASH state variable type.
#define TANGO642_S sizeof( TANGO642_T ) // State variable type's size.
#define TANGO642_S_2 ( TANGO642_S * 2 )
#define TANGO642_HASH_COUNT 16 // Hashwords in keyed PRNG (power-of-2).
#define TANGO642_HASH_SIZE ( TANGO642_HASH_COUNT * TANGO642_S )
#define TANGO642_HASH_MASK ( TANGO642_HASH_SIZE - 1 )
#define TANGO642_PAR 4 // Firewalling "parallel PRNG" size.
#define TANGO642_FN prvhash_core64 // PRVHASH core function name.
#define TANGO642_LUEC prvhash_lu64ec // Unsigned value EC load function.
#define TANGO642_EC PRVHASH_EC64 // Value EC function.
#define TANGO642_SH( v1, v2, v3, v4, v5 ) \
	{ TANGO642_T t = v1; v1 = v2; v2 = v3; v3 = v4; v4 = v5; v5 = t; }
	// 5-value shift macro.

/**
 * tango642 context structure, can be placed on stack. On systems where this
 * is relevant, the structure should be aligned to TANGO642_S bytes.
 */

typedef struct
{
	TANGO642_T Seed; ///< Keyed PRNG Seed value.
	TANGO642_T lcg; ///< Keyed PRNG lcg value.
	TANGO642_T Hash[ TANGO642_HASH_COUNT ]; ///< Keyed PRNG hash values.
	TANGO642_T SeedF[ TANGO642_PAR ]; ///< Firewalling PRNG Seed values.
	TANGO642_T lcgF[ TANGO642_PAR ]; ///< Firewalling PRNG lcg values.
	TANGO642_T HashF[ TANGO642_PAR + 1 ]; ///< Firewalling PRNG hash values.
	TANGO642_T RndBytes[ TANGO642_PAR ]; ///< The leftover random output.
	size_t RndLeft[ TANGO642_PAR ]; ///< The number of bytes left in RndBytes.
	size_t RndPos; ///< Position within the RndLeft array.
	size_t HashPos; ///< Keyed PRNG hash array position, in bytes.
} TANGO642_CTX;

/**
 * This function initializes the "tango642" structure. After the session, the
 * tango642_final() function should be called.
 *
 * Note that this function can be also used as a "conditioning" function for
 * the specified "key" and "iv" values, to minimize overhead if "iv" values
 * are pre-generated and cached. In this case, the initialized context
 * structure can be stored as a whole, and used as a substitute for key+iv
 * pair.
 *
 * When "keylen+ivlen" is larger than 1104 bits, there can be theoretical
 * "key+iv" collisions: such collisions should not pose a security threat
 * (negligible probability), but may be perceived as "non-ideal". However,
 * when the "keylen" is 1024 bits long it still allows "iv" to be 64 bits
 * long "safely".
 *
 * @param[out] ctx Pointer to the context structure. Should be aligned to
 * 8 bytes.
 * @param key0 Uniformly-random key buffer, address alignment is unimportant.
 * @param keylen Length of "key", in bytes; should be >= 16, in increments of
 * 8. Should not exceed 128 bytes.
 * @param iv0 Uniformly-random "unsecure" initialization vector (nonce),
 * address alignment is unimportant. Can be 0 if "ivlen" is also 0.
 * @param ivlen Length of "iv", in bytes, in increments of 8; can be zero.
 * Should not exceed 64 bytes.
 */

static inline void tango642_init( TANGO642_CTX* const ctx,
	const void* const key0, const size_t keylen, const void* const iv0,
	const size_t ivlen )
{
	const uint8_t* const key = (const uint8_t*) key0;
	const uint8_t* const iv = (const uint8_t*) iv0;

	memset( ctx, 0, sizeof( TANGO642_CTX ));

	// Load a key.

	TANGO642_T Seed = TANGO642_LUEC( key );
	TANGO642_T lcg = 0;

	uint8_t* const ha = (uint8_t*) ctx -> Hash;
	uint8_t* ha2 = ha - TANGO642_S;
	size_t i;

	for( i = TANGO642_S; i < keylen; i += TANGO642_S )
	{
		*(TANGO642_T*) ( ha2 + i ) = TANGO642_LUEC( key + i );
	}

	// Initialize keyed PRNG.

	for( i = 0; i < PRVHASH_INIT_COUNT; i++ )
	{
		TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ha );
	}

	// Input "iv" as external unstructured entropy.

	ha2 = ha;

	for( i = 0; i < ivlen; i += TANGO642_S )
	{
		TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ha2 );

		const TANGO642_T v = TANGO642_LUEC( iv + i );

		Seed ^= v;
		lcg ^= v;

		TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha2 + TANGO642_S ));

		ha2 += TANGO642_S_2;
	}

	for( i = i * 2; i < TANGO642_HASH_SIZE; i += TANGO642_S )
	{
		TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha + i ));
	}

	// Eliminate traces of input entropy, like it is done in hashing.

	for( i = 0; i < TANGO642_HASH_SIZE; i += TANGO642_S )
	{
		TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha + i ));
	}

	TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ha );

	// Initialize firewalling PRNG, making sure each lcg and hash value
	// receives keyed entropy thrice, or otherwise a further keyed entropy
	// input helps to reveal the key. Such entropy accumulation is the essence
	// of "firewalling".

	TANGO642_T SeedF1 = ctx -> SeedF[ 0 ];
	TANGO642_T SeedF2 = ctx -> SeedF[ 1 ];
	TANGO642_T SeedF3 = ctx -> SeedF[ 2 ];
	TANGO642_T SeedF4 = ctx -> SeedF[ 3 ];
	TANGO642_T lcgF1 = ctx -> lcgF[ 0 ];
	TANGO642_T lcgF2 = ctx -> lcgF[ 1 ];
	TANGO642_T lcgF3 = ctx -> lcgF[ 2 ];
	TANGO642_T lcgF4 = ctx -> lcgF[ 3 ];
	TANGO642_T HashF1 = ctx -> HashF[ 0 ];
	TANGO642_T HashF2 = ctx -> HashF[ 1 ];
	TANGO642_T HashF3 = ctx -> HashF[ 2 ];
	TANGO642_T HashF4 = ctx -> HashF[ 3 ];
	TANGO642_T HashF5 = ctx -> HashF[ 4 ];

	size_t hp = TANGO642_S;

	for( i = 0; i < ( TANGO642_PAR + 1 ) * 3; i++ )
	{
		// Input from keyed PRNG extends PRNG period's exponent of the output.

		SeedF4 ^= TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha + hp ));
		hp = ( hp + TANGO642_S ) & TANGO642_HASH_MASK;

		// Parallel arrangement PRNG for efficiency.

		TANGO642_FN( &SeedF1, &lcgF1, &HashF1 );
		TANGO642_FN( &SeedF2, &lcgF2, &HashF2 );
		TANGO642_FN( &SeedF3, &lcgF3, &HashF3 );
		TANGO642_FN( &SeedF4, &lcgF4, &HashF4 );

		TANGO642_SH( HashF1, HashF2, HashF3, HashF4, HashF5 );
	}

	ctx -> Seed = Seed;
	ctx -> lcg = lcg;
	ctx -> SeedF[ 0 ] = SeedF1;
	ctx -> SeedF[ 1 ] = SeedF2;
	ctx -> SeedF[ 2 ] = SeedF3;
	ctx -> SeedF[ 3 ] = SeedF4;
	ctx -> lcgF[ 0 ] = lcgF1;
	ctx -> lcgF[ 1 ] = lcgF2;
	ctx -> lcgF[ 2 ] = lcgF3;
	ctx -> lcgF[ 3 ] = lcgF4;
	ctx -> HashF[ 0 ] = HashF1;
	ctx -> HashF[ 1 ] = HashF2;
	ctx -> HashF[ 2 ] = HashF3;
	ctx -> HashF[ 3 ] = HashF4;
	ctx -> HashF[ 4 ] = HashF5;
	ctx -> HashPos = hp;
	ctx -> RndPos = TANGO642_PAR;
}

/**
 * This function applies XOR operation over the specified "message" buffer.
 * Prior to using this function, the tango642_init() function should be
 * called.
 *
 * @param[in,out] ctx Pointer to the context structure.
 * @param[in,out] msg0 Message buffer, address alignment is unimportant,
 * can be zero if msglen is zero.
 * @param msglen Message length, in bytes, can be zero.
 */

static inline void tango642_xor( TANGO642_CTX* const ctx, void* const msg0,
	size_t msglen )
{
	uint8_t* msg = (uint8_t*) msg0;

	while( 1 )
	{
		if( ctx -> RndPos == TANGO642_PAR )
		{
			TANGO642_T Seed = ctx -> Seed;
			TANGO642_T lcg = ctx -> lcg;
			TANGO642_T SeedF1 = ctx -> SeedF[ 0 ];
			TANGO642_T SeedF2 = ctx -> SeedF[ 1 ];
			TANGO642_T SeedF3 = ctx -> SeedF[ 2 ];
			TANGO642_T SeedF4 = ctx -> SeedF[ 3 ];
			TANGO642_T lcgF1 = ctx -> lcgF[ 0 ];
			TANGO642_T lcgF2 = ctx -> lcgF[ 1 ];
			TANGO642_T lcgF3 = ctx -> lcgF[ 2 ];
			TANGO642_T lcgF4 = ctx -> lcgF[ 3 ];
			TANGO642_T HashF1 = ctx -> HashF[ 0 ];
			TANGO642_T HashF2 = ctx -> HashF[ 1 ];
			TANGO642_T HashF3 = ctx -> HashF[ 2 ];
			TANGO642_T HashF4 = ctx -> HashF[ 3 ];
			TANGO642_T HashF5 = ctx -> HashF[ 4 ];
			uint8_t* const ha = (uint8_t*) ctx -> Hash;
			size_t hp = ctx -> HashPos;

#if defined( TANGO642_SIMD_AVX512 ) || defined( TANGO642_SIMD_AVX2 )
			if( msglen >= TANGO642_S * TANGO642_PAR )
			{
				__m256i vSeed = _mm256_set_epi64x( (long long) SeedF4,
					(long long) SeedF3, (long long) SeedF2,
					(long long) SeedF1 );

				__m256i vlcg = _mm256_set_epi64x( (long long) lcgF4,
					(long long) lcgF3, (long long) lcgF2, (long long) lcgF1 );

				__m256i vHash = _mm256_set_epi64x( (long long) HashF4,
					(long long) HashF3, (long long) HashF2,
					(long long) HashF1 );

				const __m256i vOne = _mm256_set1_epi64x( 1 );
				const __m256i vAA = _mm256_set1_epi64x(
					(long long) 0xAAAAAAAAAAAAAAAAULL );

				const __m256i v55 = _mm256_set1_epi64x(
					(long long) 0x5555555555555555ULL );

				do
				{
					const TANGO642_T kout = TANGO642_FN( &Seed, &lcg,
						(TANGO642_T*) ( ha + hp ));

					hp = ( hp + TANGO642_S ) & TANGO642_HASH_MASK;

					vSeed = _mm256_xor_si256( vSeed,
						_mm256_set_epi64x( (long long) kout, 0, 0, 0 ));

					const __m256i vMult = _mm256_or_si256(
						_mm256_add_epi64( vlcg, vlcg ), vOne );

				#if defined( TANGO642_SIMD_AVX512 )
					vSeed = _mm256_mullo_epi64( vSeed, vMult );
				#else // defined( TANGO642_SIMD_AVX512 )
					const __m256i sHi = _mm256_srli_epi64( vSeed, 32 );
					const __m256i mHi = _mm256_srli_epi64( vMult, 32 );
					const __m256i pLo = _mm256_mul_epu32( vSeed, vMult );
					const __m256i pC1 = _mm256_mul_epu32( sHi, vMult );
					const __m256i pC2 = _mm256_mul_epu32( vSeed, mHi );

					vSeed = _mm256_add_epi64( pLo,
						_mm256_slli_epi64( _mm256_add_epi64( pC1, pC2 ), 32 ));
				#endif // defined( TANGO642_SIMD_AVX512 )

					const __m256i vrs = _mm256_shuffle_epi32( vSeed, 0xB1 );

					vHash = _mm256_add_epi64( vHash,
						_mm256_add_epi64( vrs, vAA ));

					vlcg = _mm256_add_epi64( vlcg,
						_mm256_add_epi64( vSeed, v55 ));

					vSeed = _mm256_xor_si256( vSeed, vHash );

					const __m256i vOut = _mm256_xor_si256( vlcg, vrs );
					const __m256i vMsg = _mm256_loadu_si256(
						(const __m256i*) msg );

					_mm256_storeu_si256( (__m256i*) msg,
						_mm256_xor_si256( vMsg, vOut ));

					msg += TANGO642_S * TANGO642_PAR;
					msglen -= TANGO642_S * TANGO642_PAR;

					const TANGO642_T h0 =
						(TANGO642_T) _mm256_extract_epi64( vHash, 0 );

					vHash = _mm256_permute4x64_epi64( vHash, 0x39 );
					vHash = _mm256_insert_epi64( vHash,
						(long long) HashF5, 3 );

					HashF5 = h0;

				} while( msglen >= TANGO642_S * TANGO642_PAR );

				TANGO642_T tmp[ TANGO642_PAR ];
				_mm256_storeu_si256( (__m256i*) tmp, vSeed );
				SeedF1 = tmp[ 0 ]; SeedF2 = tmp[ 1 ];
				SeedF3 = tmp[ 2 ]; SeedF4 = tmp[ 3 ];

				_mm256_storeu_si256( (__m256i*) tmp, vlcg );
				lcgF1 = tmp[ 0 ]; lcgF2 = tmp[ 1 ];
				lcgF3 = tmp[ 2 ]; lcgF4 = tmp[ 3 ];

				_mm256_storeu_si256( (__m256i*) tmp, vHash );
				HashF1 = tmp[ 0 ]; HashF2 = tmp[ 1 ];
				HashF3 = tmp[ 2 ]; HashF4 = tmp[ 3 ];
			}
#elif defined( TANGO642_SIMD_SSE2 )
			if( msglen >= TANGO642_S * TANGO642_PAR )
			{
				__m128i s01 = _mm_set_epi64x( (long long) SeedF2,
					(long long) SeedF1 );

				__m128i s23 = _mm_set_epi64x( (long long) SeedF4,
					(long long) SeedF3 );

				__m128i l01 = _mm_set_epi64x( (long long) lcgF2,
					(long long) lcgF1 );

				__m128i l23 = _mm_set_epi64x( (long long) lcgF4,
					(long long) lcgF3 );

				__m128i h01 = _mm_set_epi64x( (long long) HashF2,
					(long long) HashF1 );

				__m128i h23 = _mm_set_epi64x( (long long) HashF4,
					(long long) HashF3 );

				const __m128i vOne = _mm_set1_epi64x( 1 );
				const __m128i vAA = _mm_set1_epi64x(
					(long long) 0xAAAAAAAAAAAAAAAAULL );

				const __m128i v55 = _mm_set1_epi64x(
					(long long) 0x5555555555555555ULL );

				do
				{
					const TANGO642_T kout = TANGO642_FN( &Seed, &lcg,
						(TANGO642_T*) ( ha + hp ));

					hp = ( hp + TANGO642_S ) & TANGO642_HASH_MASK;

					s23 = _mm_xor_si128( s23,
						_mm_set_epi64x( (long long) kout, 0 ));

					const __m128i m01 = _mm_or_si128(
						_mm_add_epi64( l01, l01 ), vOne );

					const __m128i m23 = _mm_or_si128(
						_mm_add_epi64( l23, l23 ), vOne );

					s01 = _mm_add_epi64( _mm_mul_epu32( s01, m01 ),
						_mm_slli_epi64( _mm_add_epi64(
						_mm_mul_epu32( _mm_srli_epi64( s01, 32 ), m01 ),
						_mm_mul_epu32( s01, _mm_srli_epi64( m01, 32 ))), 32 ));

					s23 = _mm_add_epi64( _mm_mul_epu32( s23, m23 ),
						_mm_slli_epi64( _mm_add_epi64(
						_mm_mul_epu32( _mm_srli_epi64( s23, 32 ), m23 ),
						_mm_mul_epu32( s23, _mm_srli_epi64( m23, 32 ))), 32 ));

					const __m128i rs01 = _mm_shuffle_epi32( s01, 0xB1 );
					const __m128i rs23 = _mm_shuffle_epi32( s23, 0xB1 );

					h01 = _mm_add_epi64( h01, _mm_add_epi64( rs01, vAA ));
					h23 = _mm_add_epi64( h23, _mm_add_epi64( rs23, vAA ));
					l01 = _mm_add_epi64( l01, _mm_add_epi64( s01, v55 ));
					l23 = _mm_add_epi64( l23, _mm_add_epi64( s23, v55 ));
					s01 = _mm_xor_si128( s01, h01 );
					s23 = _mm_xor_si128( s23, h23 );

					const __m128i o01 = _mm_xor_si128( l01, rs01 );
					const __m128i o23 = _mm_xor_si128( l23, rs23 );

					_mm_storeu_si128( (__m128i*) msg, _mm_xor_si128(
						_mm_loadu_si128( (const __m128i*) msg ), o01 ));

					_mm_storeu_si128( (__m128i*) ( msg + 16 ), _mm_xor_si128(
						_mm_loadu_si128( (const __m128i*) ( msg + 16 )), o23 ));

					msg += TANGO642_S * TANGO642_PAR;
					msglen -= TANGO642_S * TANGO642_PAR;

					const TANGO642_T h0 =
						(TANGO642_T) _mm_cvtsi128_si64( h01 );

					h01 = _mm_unpacklo_epi64( _mm_srli_si128( h01, 8 ), h23 );
					h23 = _mm_unpacklo_epi64( _mm_srli_si128( h23, 8 ),
						_mm_cvtsi64_si128( (long long) HashF5 ));

					HashF5 = h0;

				} while( msglen >= TANGO642_S * TANGO642_PAR );

				TANGO642_T tmp[ TANGO642_PAR ];
				_mm_storeu_si128( (__m128i*) tmp, s01 );
				_mm_storeu_si128( (__m128i*) ( tmp + 2 ), s23 );
				SeedF1 = tmp[ 0 ]; SeedF2 = tmp[ 1 ];
				SeedF3 = tmp[ 2 ]; SeedF4 = tmp[ 3 ];

				_mm_storeu_si128( (__m128i*) tmp, l01 );
				_mm_storeu_si128( (__m128i*) ( tmp + 2 ), l23 );
				lcgF1 = tmp[ 0 ]; lcgF2 = tmp[ 1 ];
				lcgF3 = tmp[ 2 ]; lcgF4 = tmp[ 3 ];

				_mm_storeu_si128( (__m128i*) tmp, h01 );
				_mm_storeu_si128( (__m128i*) ( tmp + 2 ), h23 );
				HashF1 = tmp[ 0 ]; HashF2 = tmp[ 1 ];
				HashF3 = tmp[ 2 ]; HashF4 = tmp[ 3 ];
			}
#else
			while( msglen >= TANGO642_S * TANGO642_PAR )
			{
				SeedF4 ^= TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha + hp ));
				hp = ( hp + TANGO642_S ) & TANGO642_HASH_MASK;

				TANGO642_T mx1, mx2;
				memcpy( &mx1, msg, TANGO642_S );
				memcpy( &mx2, msg + TANGO642_S, TANGO642_S );

				mx1 ^= TANGO642_EC( TANGO642_FN( &SeedF1, &lcgF1, &HashF1 ));
				memcpy( msg, &mx1, TANGO642_S );
				msg += TANGO642_S;

				mx2 ^= TANGO642_EC( TANGO642_FN( &SeedF2, &lcgF2, &HashF2 ));
				memcpy( msg, &mx2, TANGO642_S );
				msg += TANGO642_S;

				TANGO642_T mx3, mx4;
				memcpy( &mx3, msg, TANGO642_S );
				memcpy( &mx4, msg + TANGO642_S, TANGO642_S );

				mx3 ^= TANGO642_EC( TANGO642_FN( &SeedF3, &lcgF3, &HashF3 ));
				memcpy( msg, &mx3, TANGO642_S );
				msg += TANGO642_S;

				mx4 ^= TANGO642_EC( TANGO642_FN( &SeedF4, &lcgF4, &HashF4 ));
				memcpy( msg, &mx4, TANGO642_S );
				msg += TANGO642_S;

				TANGO642_SH( HashF1, HashF2, HashF3, HashF4, HashF5 );

				msglen -= TANGO642_S * TANGO642_PAR;
			}
#endif

			SeedF4 ^= TANGO642_FN( &Seed, &lcg, (TANGO642_T*) ( ha + hp ));
			hp = ( hp + TANGO642_S ) & TANGO642_HASH_MASK;

			ctx -> RndBytes[ 0 ] = TANGO642_FN( &SeedF1, &lcgF1, &HashF1 );
			ctx -> RndBytes[ 1 ] = TANGO642_FN( &SeedF2, &lcgF2, &HashF2 );
			ctx -> RndBytes[ 2 ] = TANGO642_FN( &SeedF3, &lcgF3, &HashF3 );
			ctx -> RndBytes[ 3 ] = TANGO642_FN( &SeedF4, &lcgF4, &HashF4 );

			ctx -> RndLeft[ 0 ] = TANGO642_S;
			ctx -> RndLeft[ 1 ] = TANGO642_S;
			ctx -> RndLeft[ 2 ] = TANGO642_S;
			ctx -> RndLeft[ 3 ] = TANGO642_S;
			ctx -> RndPos = 0;

			ctx -> Seed = Seed;
			ctx -> lcg = lcg;
			ctx -> SeedF[ 0 ] = SeedF1;
			ctx -> SeedF[ 1 ] = SeedF2;
			ctx -> SeedF[ 2 ] = SeedF3;
			ctx -> SeedF[ 3 ] = SeedF4;
			ctx -> lcgF[ 0 ] = lcgF1;
			ctx -> lcgF[ 1 ] = lcgF2;
			ctx -> lcgF[ 2 ] = lcgF3;
			ctx -> lcgF[ 3 ] = lcgF4;
			ctx -> HashF[ 0 ] = HashF2; // Store shifted.
			ctx -> HashF[ 1 ] = HashF3;
			ctx -> HashF[ 2 ] = HashF4;
			ctx -> HashF[ 3 ] = HashF5;
			ctx -> HashF[ 4 ] = HashF1;
			ctx -> HashPos = hp;
		}

		size_t p = ctx -> RndPos;

		while( 1 )
		{
			size_t rl = ctx -> RndLeft[ p ];

			if( msglen < rl )
			{
				if( msglen != 0 )
				{
					TANGO642_T RndBytes = ctx -> RndBytes[ p ];
					ctx -> RndLeft[ p ] = rl - msglen;

					do
					{
						*msg ^= (uint8_t) RndBytes;
						RndBytes >>= 8;
						msg++;
					} while( --msglen != 0 );

					ctx -> RndBytes[ p ] = RndBytes;
				}

				ctx -> RndPos = p;
				return;
			}

			TANGO642_T RndBytes = ctx -> RndBytes[ p ];
			msglen -= rl;

			do
			{
				*msg ^= (uint8_t) RndBytes;
				RndBytes >>= 8;
				msg++;
			} while( --rl != 0 );

			if( ++p == TANGO642_PAR )
			{
				ctx -> RndPos = p;
				break;
			}
		}
	}
}

/**
 * Function finalizes the XOR session.
 *
 * @param[in,out] ctx Pointer to the context structure.
 */

static inline void tango642_final( TANGO642_CTX* const ctx )
{
	memset( ctx, 0, sizeof( TANGO642_CTX ));
}

/**
 * This is a "fun concept" XOR session finalization function, to better stand
 * yet unknown quantum-temporal-level malevolent ET challenges (then,
 * increasing TANGO642_HASH_COUNT to some more serious numbers would be
 * necessary).
 *
 * @param[in,out] ctx Pointer to the context structure.
 */

static inline void tango642_final_selfdestruct( TANGO642_CTX* const ctx )
{
	TANGO642_CTX pad;
	const size_t c = sizeof( TANGO642_CTX );

	memset( &pad, 0, c );
	tango642_xor( ctx, &pad, c );

	memcpy( ctx, &pad, c );

	// Now needs an immediate processor's cache system sync with the main
	// memory. Trouble if unpadded *ctx's traces remained in cache, on any
	// core.

	memset( ctx, 0, c );
	memset( &pad, 0, c );
}

#endif // TANGO642_INCLUDED
