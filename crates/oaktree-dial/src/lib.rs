use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

const HEAD_START: Duration = Duration::from_millis(250);

fn alternating(found: Vec<SocketAddr>) -> VecDeque<SocketAddr> {
    let first_is_v6 = found.first().is_some_and(SocketAddr::is_ipv6);
    let (mut own, mut other): (VecDeque<_>, VecDeque<_>) =
        found.into_iter().partition(|address| address.is_ipv6() == first_is_v6);
    let mut order = VecDeque::new();
    while !own.is_empty() || !other.is_empty() {
        order.extend(own.pop_front());
        order.extend(other.pop_front());
    }
    order
}

pub async fn first_to_answer<T, E, F>(
    addresses: Vec<SocketAddr>,
    dial: impl Fn(SocketAddr) -> F,
) -> Result<T, Option<E>>
where
    F: Future<Output = Result<T, E>>,
{
    let mut waiting = alternating(addresses);
    let mut trying = FuturesUnordered::new();
    let mut last = None;
    loop {
        if let Some(address) = waiting.pop_front() {
            trying.push(dial(address));
        } else if trying.is_empty() {
            return Err(last);
        }
        let mut pause = std::pin::pin!(tokio::time::sleep(HEAD_START));
        tokio::select! {
            Some(answer) = trying.next() => match answer {
                Ok(connected) => return Ok(connected),
                Err(error) => last = Some(error),
            },
            () = pause.as_mut(), if !waiting.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn all(texts: &[&str]) -> Vec<SocketAddr> {
        texts.iter().filter_map(|text| text.parse().ok()).collect()
    }

    #[test]
    fn families_take_turns() {
        let found = all(&["[::1]:1", "[::2]:1", "1.1.1.1:1", "[::3]:1"]);
        let order: Vec<SocketAddr> = alternating(found).into();
        assert_eq!(order, all(&["[::1]:1", "1.1.1.1:1", "[::2]:1", "[::3]:1"]));
    }

    #[tokio::test]
    async fn a_silent_address_does_not_hold_up_the_next() {
        let start = Instant::now();
        let dial = |address: SocketAddr| async move {
            if address.is_ipv6() {
                std::future::pending::<()>().await;
            }
            Ok::<_, ()>(address)
        };
        let addresses = all(&["[::1]:1", "1.1.1.1:1"]);
        let answered = first_to_answer(addresses, dial).await;
        assert_eq!(answered, Ok(all(&["1.1.1.1:1"])[0]));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn the_last_failure_is_told() {
        let dial = |address: SocketAddr| async move { Err::<(), _>(address.port()) };
        assert_eq!(first_to_answer(all(&["1.1.1.1:1", "1.1.1.1:2"]), dial).await, Err(Some(2)));
        assert_eq!(first_to_answer(Vec::new(), dial).await, Err(None));
    }
}
