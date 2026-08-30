use anyhow::Result;
use bincode::Options;
use chrono::{Datelike, Timelike, Utc};
use clap::{Args, Parser, Subcommand};
use ecdsa::hazmat::VerifyPrimitive;
use k256::PublicKey;
use std::{
    convert::TryFrom,
    fs,
    path::{Path, PathBuf},
};
#[allow(unused_imports)]
use tofn::{
    collections::{TypedUsize, VecMap},
    crypto_tools::message_digest::MessageDigest,
    gg20,
    gg20::{
        ceygen::Ceygen,
        keygen::{KeygenPartyId, KeygenShareId, SecretKeyShare},
        sign::{new_sign, SignParties, SignShareId},
    },
    sdk::api::{PartyShareCounts, Protocol},
};
use tracing::info;
use zeroize::Zeroize;

use self::execute::execute_protocol;

pub(crate) const PARTY_SHARE_COUNTS_FILE: &str = "party_share_counts";

/// CLI, mostly for debugging and local key generation
#[derive(Parser, Debug)]
#[clap(name = "tofn")]
#[clap(about = "A driver to test the Entropy fork of the tofn library")]
#[clap(version, long_about = None)]
struct Cli {
    /// Name of the person to greet
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Ceygen(CeygenCli),
    Sign(SignCli),
}

#[derive(Debug, Args)]
struct CeygenCli {
    /// parties participating; Note: parties >= threshold + 1
    #[clap(short = 'p', long = "parties")]
    parties: usize,
    /// t+1 parties required to participate to produce a signature
    #[clap(short = 't', long = "threshold")]
    threshold: usize,
    /// Big endian integer array of Alice's secret_key.
    /// If no key given, a random key is generated.
    #[clap(short = 'k', long = "alice_key")]
    alice_key_byte_array: Option<Vec<u8>>,
    #[clap(short = 'o', long = "output_directory")]
    dir: Option<String>,
}

#[derive(Debug, Args)]
struct SignCli {
    /// Directory where keys are stored
    #[clap(short = 'd', long = "directory")]
    dir: String,
    /// Parties to use for signing; Eg if signing with parties 0,1,3, use -p 0 -p 1 -p 3
    #[clap(short = 'p', long = "parties", required = true)]
    parties: Vec<usize>,
    /// 32 byte array to sign, default to [42;32]
    #[clap(short = 'm', long = "msg_digest")]
    msg_digest: Option<String>,
}

pub fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    match args.command {
        Commands::Ceygen(cli) => ceygen(cli),
        Commands::Sign(cli) => sign(cli),
    }
}

/// Use `alice_key` to generate `threshold` of `parties` shares, write to directory `dir`.
fn ceygen(cli: CeygenCli) -> anyhow::Result<()> {
    // https://docs.rs/rand/latest/rand/rngs/struct.OsRng.html
    use rand_core::{OsRng, RngCore};

    // Honour `--alice_key` when it is given. This used to be ignored: a random key was always
    // generated, so an operator who passed an existing key silently got shares of a different key
    // instead of an error.
    //
    // Note that a key passed this way is visible to every other process on the machine through the
    // process table, and is recorded in the shell history. Prefer letting the CLI generate one.
    let mut key = [0u8; 32];
    match cli.alice_key_byte_array {
        Some(ref provided) => {
            if provided.len() != key.len() {
                return Err(anyhow::Error::msg(format!(
                    "alice_key must be exactly {} bytes, got {}",
                    key.len(),
                    provided.len()
                )));
            }
            key.copy_from_slice(provided);
        }
        None => OsRng.fill_bytes(&mut key),
    }
    let ceygen = tofn::gg20::ceygen::ceygen(cli.parties, cli.threshold, &key);
    key.zeroize();
    let ceygen = ceygen?;
    write_ceygen_results(ceygen, cli.dir.map(PathBuf::from))?;
    Ok(())
}

/// Upper bound on the size of a bincode-encoded file read back by `sign`.
///
/// `bincode::DefaultOptions` imposes no limit of its own, so a length prefix in the file drives an
/// allocation of whatever size it names. The files are written by `ceygen` above and a single share
/// is a few kilobytes; this bound is generous for a 1000-share group and still refuses a file that
/// claims to be gigabytes.
const MAX_ENCODED_FILE_SIZE: u64 = 8 * 1024 * 1024;

/// Read and decode a bincode-encoded file, bounding the allocation the encoding can request.
fn read_bincode<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path)
        .map_err(|err| anyhow::Error::new(err).context(format!("cannot read {}", path.display())))?;
    let bincode = bincode::DefaultOptions::new().with_limit(MAX_ENCODED_FILE_SIZE);
    bincode.deserialize(&bytes).map_err(|err| {
        anyhow::Error::new(err).context(format!("cannot decode {}", path.display()))
    })
}

/// Read keys `key_array` from `dir` and sign message `msg_digest`.
fn sign(cli: SignCli) -> anyhow::Result<()> {
    // read data from keygen directory
    let dir = PathBuf::from(&cli.dir);
    let party_share_counts: PartyShareCounts<KeygenPartyId> =
        read_bincode(&dir.join(PARTY_SHARE_COUNTS_FILE))?;

    let secret_key_shares: VecMap<KeygenShareId, SecretKeyShare> = cli
        .parties
        .iter()
        .map(|index| read_bincode(&dir.join(index.to_string())))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .collect();

    // sign
    let sign_parties = {
        let mut sign_parties = SignParties::with_max_size(party_share_counts.party_count());
        for i in &cli.parties {
            sign_parties.add(TypedUsize::from_usize(*i)).unwrap();
        }
        sign_parties
    };

    let keygen_share_ids = VecMap::<SignShareId, _>::from_vec(
        party_share_counts.share_id_subset(&sign_parties).unwrap(),
    );
    let msg_digest = match cli.msg_digest.as_ref() {
        Some(s) => hex::decode(s).expect("Decoding failed"),
        None => vec![42; 32],
    };
    let msg_to_sign = MessageDigest::try_from(&*msg_digest).unwrap();
    let sign_shares = keygen_share_ids.map(|keygen_share_id| {
        let secret_key_share = secret_key_shares.get(keygen_share_id).unwrap();
        new_sign(
            secret_key_share.group(),
            secret_key_share.share(),
            &sign_parties,
            &msg_to_sign,
            #[cfg(feature = "malicious")]
            gg20::sign::malicious::Behaviour::Honest,
        )
        .unwrap()
    });
    let sign_share_outputs = execute_protocol(sign_shares).unwrap();
    let signatures = sign_share_outputs.map(|output| match output {
        Protocol::NotDone(_) => panic!("sign share not done yet"),
        Protocol::Done(result) => result.expect("sign share finished with error"),
    });

    // grab pubkey from one of the shares
    let vkey = secret_key_shares
        .get(TypedUsize::from_usize(0))
        .unwrap()
        .group()
        .verifying_key();

    // verify a signature
    let sig = signatures.get(TypedUsize::from_usize(0)).unwrap();
    let pk: PublicKey = vkey.into();
    assert!(pk
        .as_affine()
        .verify_prehashed((&msg_to_sign).into(), sig)
        .is_ok());

    info!(
        "message: {:?} successfully signed by parties: {:?}",
        msg_to_sign, cli.parties
    );
    Ok(())
}

/// Write ceygen results to an output directory.
///
/// The share files hold each party's secret share scalar and Paillier decryption key in the clear -
/// this CLI has no key store to encrypt them with - so the directory and the files inside it are
/// created with owner-only permissions on Unix. Without that they inherit the process umask, which
/// on a default configuration leaves long-lived private key material world-readable.
fn write_ceygen_results(ceygen: Ceygen, output_dir: Option<PathBuf>) -> Result<()> {
    let path = output_dir.unwrap_or_else(|| {
        let timestamp = timestamp();
        PathBuf::from(format!("tofn_ceygen_{timestamp}"))
    });
    create_private_dir(&path)?;

    // write secret key shares and party share counts to dir
    let (psce, skse) = ceygen;
    // Every write is checked: a failure here used to panic in the middle of the loop, leaving a
    // directory of shares that looks complete but is not.
    for (index, encoded_share) in skse.into_iter() {
        write_private_file(&path.join(index.to_string()), &encoded_share)?;
    }
    // `party_share_counts` is public information, but it lives in the same owner-only directory.
    fs::write(path.join(PARTY_SHARE_COUNTS_FILE), psce)?;

    info!("ceygen keyshares written to: {}", path.display());
    Ok(())
}

/// Create a directory that only its owner can enter, where the platform supports it.
fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    {
        // On other platforms the directory inherits the parent's ACL; there is no portable
        // equivalent of mode 0700 here.
        fs::create_dir(path)?;
    }
    Ok(())
}

/// Write a file that only its owner can read, where the platform supports it.
fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
    }
    Ok(())
}

/// helper, get a quick timestamp
fn timestamp() -> String {
    let now = Utc::now();
    format!(
        "{}{}{}:{}{}{}",
        now.year(),
        now.month(),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

mod execute {
    //! Single-threaded generic protocol execution
    // copy pasted from tests/single_thread/execute.rs

    use tofn::{
        collections::{HoleVecMap, TypedUsize, VecMap},
        sdk::api::{BytesVec, Protocol, TofnResult},
    };
    use tracing::{debug, warn};

    pub fn execute_protocol<F, K, P, const MAX_MSG_IN_LEN: usize>(
        mut parties: VecMap<K, Protocol<F, K, P, MAX_MSG_IN_LEN>>,
    ) -> TofnResult<VecMap<K, Protocol<F, K, P, MAX_MSG_IN_LEN>>>
    where
        K: Clone,
    {
        let mut current_round = 0;
        while nobody_done(&parties) {
            current_round += 1;
            parties = next_round(parties, current_round)?;
        }
        Ok(parties)
    }

    pub fn nobody_done<F, K, P, const MAX_MSG_IN_LEN: usize>(
        parties: &VecMap<K, Protocol<F, K, P, MAX_MSG_IN_LEN>>,
    ) -> bool {
        // warn if there's disagreement
        let (mut done, mut not_done) = (
            Vec::with_capacity(parties.len()),
            Vec::with_capacity(parties.len()),
        );
        for (i, party) in parties.iter() {
            if matches!(party, Protocol::Done(_)) {
                done.push(i);
            } else {
                not_done.push(i);
            }
        }
        if !done.is_empty() && !not_done.is_empty() {
            warn!(
                "disagreement: done parties {:?}, not done parties {:?}",
                done, not_done
            );
        }
        done.is_empty()
    }

    fn next_round<F, K, P, const MAX_MSG_IN_LEN: usize>(
        parties: VecMap<K, Protocol<F, K, P, MAX_MSG_IN_LEN>>,
        current_round: usize,
    ) -> TofnResult<VecMap<K, Protocol<F, K, P, MAX_MSG_IN_LEN>>>
    where
        K: Clone,
    {
        // extract current round from parties
        let mut rounds: VecMap<K, _> = parties
            .into_iter()
            .map(|(i, party)| match party {
                Protocol::NotDone(round) => round,
                Protocol::Done(_) => panic!("next_round called but party {} is done", i),
            })
            .collect();

        // deliver bcasts
        let bcasts: VecMap<K, Option<BytesVec>> = rounds
            .iter()
            .map(|(_, round)| round.bcast_out().cloned())
            .collect();
        for (from, bcast) in bcasts.into_iter() {
            if let Some(bytes) = bcast {
                if from.as_usize() == 0 {
                    debug!("round {} bcast byte length {}", current_round, bytes.len());
                }

                for (_, round) in rounds.iter_mut() {
                    round.msg_in(
                        round
                            .info()
                            .party_share_counts()
                            .share_to_party_id(from)
                            .unwrap(),
                        &bytes,
                    )?;
                }
            }
        }

        // deliver p2ps
        let all_p2ps: VecMap<K, Option<HoleVecMap<K, BytesVec>>> = rounds
            .iter()
            .map(|(_, round)| round.p2ps_out().cloned())
            .collect();
        for (from, p2ps) in all_p2ps.into_iter() {
            if let Some(p2ps) = p2ps {
                if from.as_usize() == 0 {
                    debug!(
                        "round {} p2p byte length {}",
                        current_round,
                        p2ps.get(TypedUsize::from_usize(1)).unwrap().len()
                    );
                }
                for (_, bytes) in p2ps {
                    for (_, round) in rounds.iter_mut() {
                        round.msg_in(
                            round
                                .info()
                                .party_share_counts()
                                .share_to_party_id(from)
                                .unwrap(), // no easy access to from_party_id
                            &bytes,
                        )?;
                    }
                }
            }
        }

        // compute next round's parties
        rounds
            .into_iter()
            .map(|(i, round)| {
                if round.expecting_more_msgs_this_round() {
                    warn!(
                        "all messages delivered this round but party {} still expecting messages",
                        i,
                    );
                }
                round.execute_next_round()
            })
            .collect::<TofnResult<_>>()
    }
}
